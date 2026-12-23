// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/clippolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
)

const invalidClipboardPolicy = "A clipboard policy needs a name, a priority from 1 to 1000, the operations it decides (copy, paste), " +
	"an action (allow, deny), limits within the installation's, at most 100 subjects and 100 targets of the organization, " +
	"and attribute filters only in place of named subjects or targets."

// clipboardPolicyCaller is accessCaller for clipboard policies (ADR-0160).
func (s *Server) clipboardPolicyCaller(ctx context.Context, org uuid.UUID, perm authz.Permission, write bool) (c caller, visible, allowed bool, err error) {
	if s.ClipboardPolicies == nil {
		return c, false, false, errors.New("clipboard policies not configured")
	}
	if c, err = s.caller(ctx, org); err != nil {
		return c, false, false, err
	}
	install := authz.InstallOrgsRead
	if write {
		install = authz.InstallOrgsWrite
	}
	return c, c.visible(), c.may(perm, install), nil
}

func fromAPIClipboardPolicy(b apigen.ClipboardPolicyInput) clippolicy.Input {
	in := clippolicy.Input{
		Name: b.Name, Description: deref(b.Description), Priority: b.Priority, Action: string(b.Action),
		CopyMaxChars: deref(b.CopyMaxChars), PasteMaxChars: deref(b.PasteMaxChars),
		DownloadMaxBytes: deref(b.DownloadMaxBytes), UploadMaxBytes: deref(b.UploadMaxBytes),
		UserFilter: fromAPIFilter(b.UserFilter), AssetFilter: fromAPIFilter(b.AssetFilter), AccountNames: deref(b.AccountNames),
	}
	for _, op := range b.Operations {
		in.Operations = append(in.Operations, string(op))
	}
	if b.Status != nil {
		in.Status = string(*b.Status)
	}
	if b.Subjects != nil {
		in.Users, in.Groups = ids(b.Subjects.Users), ids(b.Subjects.Groups)
	}
	if b.Targets != nil {
		in.Nodes, in.Assets, in.Accounts = ids(b.Targets.Nodes), ids(b.Targets.Assets), ids(b.Targets.Accounts)
	}
	return in
}

func toAPIClipboardPolicy(p clippolicy.Policy) apigen.ClipboardPolicy {
	out := apigen.ClipboardPolicy{
		Id: p.ID, OrgId: p.OrgID, Name: p.Name, Description: p.Description, Status: apigen.OrganizationStatus(p.Status),
		Priority: p.Priority, Everyone: p.Everyone,
		Subjects:    apigen.CommandPolicySubjects{Users: &p.Users, Groups: &p.Groups},
		UserFilter:  toAPIFilter(p.UserFilter),
		Targets:     apigen.CommandPolicyTargets{Nodes: &p.Nodes, Assets: &p.Assets, Accounts: &p.Accounts},
		AssetFilter: toAPIFilter(p.AssetFilter), AccountNames: names(p.AccountNames),
		Operations: []apigen.ClipboardOperation{}, Action: apigen.ClipboardPolicyAction(p.Action),
		CopyMaxChars: p.CopyMaxChars, PasteMaxChars: p.PasteMaxChars,
		DownloadMaxBytes: p.DownloadMaxBytes, UploadMaxBytes: p.UploadMaxBytes,
		Version: p.Version, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
	for _, op := range p.Operations {
		out.Operations = append(out.Operations, apigen.ClipboardOperation(op))
	}
	return out
}

// ListClipboardPolicies implements GET /orgs/{orgId}/clipboard-policies.
func (s *Server) ListClipboardPolicies(ctx context.Context, req apigen.ListClipboardPoliciesRequestObject) (apigen.ListClipboardPoliciesResponseObject, error) {
	_, visible, allowed, err := s.clipboardPolicyCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListClipboardPolicies404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListClipboardPolicies403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	bad := apigen.ListClipboardPolicies400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return bad, nil
	}
	policies, next, err := s.ClipboardPolicies.List(ctx, req.OrgId, deref(req.Params.Q), p)
	if errors.Is(err, iam.ErrInvalid) {
		return bad, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.ClipboardPolicyPage{Items: []apigen.ClipboardPolicy{}}
	for _, pol := range policies {
		out.Items = append(out.Items, toAPIClipboardPolicy(pol))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListClipboardPolicies200JSONResponse(out), nil
}

type rawCreateClipboardPolicy struct{ idempotency.Response }

func (r rawCreateClipboardPolicy) VisitCreateClipboardPolicyResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// CreateClipboardPolicy implements POST /orgs/{orgId}/clipboard-policies.
func (s *Server) CreateClipboardPolicy(ctx context.Context, req apigen.CreateClipboardPolicyRequestObject) (apigen.CreateClipboardPolicyResponseObject, error) {
	c, visible, allowed, err := s.clipboardPolicyCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateClipboardPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateClipboardPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	in := fromAPIClipboardPolicy(*req.Body)
	if err := clippolicy.Check(in); err != nil {
		return apigen.CreateClipboardPolicy400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidClipboardPolicy)}, nil
	}
	resp, err := s.created(ctx, req.OrgId, c.user.ID, "createClipboardPolicy", req.Params.IdempotencyKey, req.Body,
		"POLICY_NAME_TAKEN", "Policy name already in use", invalidClipboardPolicy,
		func(ctx context.Context, tx pgx.Tx) (any, string, error) {
			p, err := clippolicy.CreateTx(ctx, tx, req.OrgId, in)
			return toAPIClipboardPolicy(p), BasePath + "/orgs/" + req.OrgId.String() + "/clipboard-policies/" + p.ID.String(), err
		})
	if err != nil {
		return nil, err
	}
	return rawCreateClipboardPolicy{resp}, nil
}

// GetClipboardPolicy implements GET /orgs/{orgId}/clipboard-policies/{policyId}.
func (s *Server) GetClipboardPolicy(ctx context.Context, req apigen.GetClipboardPolicyRequestObject) (apigen.GetClipboardPolicyResponseObject, error) {
	_, visible, allowed, err := s.clipboardPolicyCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	nf := apigen.GetClipboardPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetClipboardPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, err := s.ClipboardPolicies.Get(ctx, req.OrgId, req.PolicyId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetClipboardPolicy200JSONResponse(toAPIClipboardPolicy(p)), nil
}

// ReplaceClipboardPolicy implements PUT /orgs/{orgId}/clipboard-policies/{policyId}.
func (s *Server) ReplaceClipboardPolicy(ctx context.Context, req apigen.ReplaceClipboardPolicyRequestObject) (apigen.ReplaceClipboardPolicyResponseObject, error) {
	_, visible, allowed, err := s.clipboardPolicyCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	nf := apigen.ReplaceClipboardPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ReplaceClipboardPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, err := s.ClipboardPolicies.Replace(ctx, req.OrgId, req.PolicyId, fromAPIClipboardPolicy(*req.Body))
	switch {
	case errors.Is(err, iam.ErrInvalid):
		return apigen.ReplaceClipboardPolicy400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidClipboardPolicy)}, nil
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.ReplaceClipboardPolicy409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("POLICY_NAME_TAKEN", "Policy name already in use")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.ReplaceClipboardPolicy200JSONResponse(toAPIClipboardPolicy(p)), nil
}

// DeleteClipboardPolicy implements DELETE /orgs/{orgId}/clipboard-policies/{policyId}.
func (s *Server) DeleteClipboardPolicy(ctx context.Context, req apigen.DeleteClipboardPolicyRequestObject) (apigen.DeleteClipboardPolicyResponseObject, error) {
	_, visible, allowed, err := s.clipboardPolicyCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	nf := apigen.DeleteClipboardPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteClipboardPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.ClipboardPolicies.Delete(ctx, req.OrgId, req.PolicyId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.DeleteClipboardPolicy204Response{}, nil
}
