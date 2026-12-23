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
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
	"github.com/su2626/bastionos/services/controlplane/internal/maskpolicy"
)

const invalidMaskingPolicy = "A masking policy needs a name, a priority from 1 to 1000, 1 to 50 column patterns of at most 128 bytes, " +
	"a method (redact, partial, email, hash), the SQL protocols it applies to, and at most 100 subjects and 100 targets of the organization."

// maskingPolicyCaller is accessCaller for masking policies (ADR-0108).
func (s *Server) maskingPolicyCaller(ctx context.Context, org uuid.UUID, perm authz.Permission, write bool) (c caller, visible, allowed bool, err error) {
	if s.MaskingPolicies == nil {
		return c, false, false, errors.New("masking policies not configured")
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

func fromAPIMaskingPolicy(b apigen.MaskingPolicyInput) maskpolicy.Input {
	in := maskpolicy.Input{
		Name: b.Name, Description: deref(b.Description), Priority: b.Priority, Columns: b.Columns, Method: string(b.Method),
		KeepStart: deref(b.KeepStart), KeepEnd: deref(b.KeepEnd), MaskText: deref(b.MaskText),
		UserFilter: fromAPIFilter(b.UserFilter), AssetFilter: fromAPIFilter(b.AssetFilter), AccountNames: deref(b.AccountNames),
	}
	if b.Protocols != nil {
		for _, p := range *b.Protocols {
			in.Protocols = append(in.Protocols, string(p))
		}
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

func toAPIMaskingPolicy(p maskpolicy.Policy) apigen.MaskingPolicy {
	return apigen.MaskingPolicy{
		Id: p.ID, OrgId: p.OrgID, Name: p.Name, Description: p.Description, Status: apigen.OrganizationStatus(p.Status),
		Priority: p.Priority, Columns: p.Columns, Method: apigen.MaskingMethod(p.Method), KeepStart: p.KeepStart, KeepEnd: p.KeepEnd,
		Protocols: p.Protocols,
		Subjects:  apigen.CommandPolicySubjects{Users: &p.Users, Groups: &p.Groups},
		Everyone:  p.Everyone,
		Targets:   apigen.CommandPolicyTargets{Nodes: &p.Nodes, Assets: &p.Assets, Accounts: &p.Accounts},
		Version:   p.Version,
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
		MaskText: p.MaskText, UserFilter: toAPIFilter(p.UserFilter), AssetFilter: toAPIFilter(p.AssetFilter),
		AccountNames: names(p.AccountNames),
	}
}

// invalidMaskingPolicyDetail says why in was refused: the rule's problem
// when there is one.
func invalidMaskingPolicyDetail(err error) string {
	var re *maskpolicy.ErrRule
	if errors.As(err, &re) {
		return re.Reason
	}
	return invalidMaskingPolicy
}

// ListMaskingPolicies implements GET /orgs/{orgId}/masking-policies.
func (s *Server) ListMaskingPolicies(ctx context.Context, req apigen.ListMaskingPoliciesRequestObject) (apigen.ListMaskingPoliciesResponseObject, error) {
	_, visible, allowed, err := s.maskingPolicyCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListMaskingPolicies404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListMaskingPolicies403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	bad := apigen.ListMaskingPolicies400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return bad, nil
	}
	policies, next, err := s.MaskingPolicies.List(ctx, req.OrgId, deref(req.Params.Q), p)
	if errors.Is(err, iam.ErrInvalid) {
		return bad, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.MaskingPolicyPage{Items: []apigen.MaskingPolicy{}}
	for _, pol := range policies {
		out.Items = append(out.Items, toAPIMaskingPolicy(pol))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListMaskingPolicies200JSONResponse(out), nil
}

type rawCreateMaskingPolicy struct{ idempotency.Response }

func (r rawCreateMaskingPolicy) VisitCreateMaskingPolicyResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// CreateMaskingPolicy implements POST /orgs/{orgId}/masking-policies.
func (s *Server) CreateMaskingPolicy(ctx context.Context, req apigen.CreateMaskingPolicyRequestObject) (apigen.CreateMaskingPolicyResponseObject, error) {
	c, visible, allowed, err := s.maskingPolicyCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateMaskingPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateMaskingPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	in := fromAPIMaskingPolicy(*req.Body)
	if err := maskpolicy.Check(in); err != nil {
		return apigen.CreateMaskingPolicy400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidMaskingPolicyDetail(err))}, nil
	}
	resp, err := s.created(ctx, req.OrgId, c.user.ID, "createMaskingPolicy", req.Params.IdempotencyKey, req.Body,
		"POLICY_NAME_TAKEN", "Policy name already in use", invalidMaskingPolicy,
		func(ctx context.Context, tx pgx.Tx) (any, string, error) {
			p, err := maskpolicy.CreateTx(ctx, tx, req.OrgId, in)
			return toAPIMaskingPolicy(p), BasePath + "/orgs/" + req.OrgId.String() + "/masking-policies/" + p.ID.String(), err
		})
	if err != nil {
		return nil, err
	}
	return rawCreateMaskingPolicy{resp}, nil
}

// GetMaskingPolicy implements GET /orgs/{orgId}/masking-policies/{policyId}.
func (s *Server) GetMaskingPolicy(ctx context.Context, req apigen.GetMaskingPolicyRequestObject) (apigen.GetMaskingPolicyResponseObject, error) {
	_, visible, allowed, err := s.maskingPolicyCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	nf := apigen.GetMaskingPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetMaskingPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, err := s.MaskingPolicies.Get(ctx, req.OrgId, req.PolicyId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetMaskingPolicy200JSONResponse(toAPIMaskingPolicy(p)), nil
}

// ReplaceMaskingPolicy implements PUT /orgs/{orgId}/masking-policies/{policyId}.
func (s *Server) ReplaceMaskingPolicy(ctx context.Context, req apigen.ReplaceMaskingPolicyRequestObject) (apigen.ReplaceMaskingPolicyResponseObject, error) {
	_, visible, allowed, err := s.maskingPolicyCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	nf := apigen.ReplaceMaskingPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ReplaceMaskingPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, err := s.MaskingPolicies.Replace(ctx, req.OrgId, req.PolicyId, fromAPIMaskingPolicy(*req.Body))
	switch {
	case errors.Is(err, iam.ErrInvalid):
		return apigen.ReplaceMaskingPolicy400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidMaskingPolicyDetail(err))}, nil
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.ReplaceMaskingPolicy409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("POLICY_NAME_TAKEN", "Policy name already in use")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.ReplaceMaskingPolicy200JSONResponse(toAPIMaskingPolicy(p)), nil
}

// DeleteMaskingPolicy implements DELETE /orgs/{orgId}/masking-policies/{policyId}.
func (s *Server) DeleteMaskingPolicy(ctx context.Context, req apigen.DeleteMaskingPolicyRequestObject) (apigen.DeleteMaskingPolicyResponseObject, error) {
	_, visible, allowed, err := s.maskingPolicyCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	nf := apigen.DeleteMaskingPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteMaskingPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.MaskingPolicies.Delete(ctx, req.OrgId, req.PolicyId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.DeleteMaskingPolicy204Response{}, nil
}
