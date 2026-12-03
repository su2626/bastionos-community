// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/commandpolicy"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
)

const invalidCommandPolicy = "A command policy needs a name, a priority from 1 to 1000, an action (allow, deny, alert, review), a match " +
	"(exact, contains, regex), 1 to 50 patterns of at most 1,024 bytes, known protocol names, and at most 100 subjects and " +
	"100 targets of the organization."

// commandPolicyCaller is accessCaller for command policies.
func (s *Server) commandPolicyCaller(ctx context.Context, org uuid.UUID, perm authz.Permission, write bool) (c caller, visible, allowed bool, err error) {
	if s.CommandPolicies == nil {
		return c, false, false, errors.New("command policies not configured")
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

func fromAPICommandPolicy(b apigen.CommandPolicyInput) commandpolicy.Input {
	in := commandpolicy.Input{
		Name: b.Name, Description: deref(b.Description), Priority: b.Priority, Action: string(b.Action), Match: string(b.Match),
		Patterns: b.Patterns, IgnoreCase: b.IgnoreCase == nil || *b.IgnoreCase, Protocols: deref(b.Protocols),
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
	if b.Review != nil {
		in.ReviewUsers, in.ReviewGroups, in.ReviewMinutes = ids(b.Review.Users), ids(b.Review.Groups), deref(b.Review.Minutes)
	}
	return in
}

func toAPICommandPolicy(p commandpolicy.Policy) apigen.CommandPolicy {
	var review *apigen.CommandPolicyReview
	if p.Action == cmdpolicy.ActionReview {
		review = &apigen.CommandPolicyReview{Users: &p.ReviewUsers, Groups: &p.ReviewGroups, Minutes: &p.ReviewMinutes}
	}
	return apigen.CommandPolicy{
		Review: review,
		Id:     p.ID, OrgId: p.OrgID, Name: p.Name, Description: p.Description, Status: apigen.OrganizationStatus(p.Status),
		Priority: p.Priority, Action: apigen.CommandPolicyAction(p.Action), Match: apigen.CommandPolicyMatch(p.Match),
		Patterns: p.Patterns, IgnoreCase: p.IgnoreCase, Protocols: p.Protocols,
		Subjects:  apigen.CommandPolicySubjects{Users: &p.Users, Groups: &p.Groups},
		Everyone:  p.Everyone,
		Targets:   apigen.CommandPolicyTargets{Nodes: &p.Nodes, Assets: &p.Assets, Accounts: &p.Accounts},
		Version:   p.Version,
		CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
}

// invalidCommandPolicyDetail says why in was refused: the pattern's
// problem when there is one.
func invalidCommandPolicyDetail(err error) string {
	var pe *commandpolicy.ErrPattern
	switch {
	case errors.As(err, &pe):
		return pe.Reason
	case errors.Is(err, commandpolicy.ErrReviewProtocol):
		return "A review policy applies to SSH only: its protocols are [ssh]."
	case errors.Is(err, commandpolicy.ErrNoReviewer):
		return "A review policy names at least one reviewer (a member or a group)."
	}
	return invalidCommandPolicy
}

// ListCommandPolicies implements GET /orgs/{orgId}/command-policies.
func (s *Server) ListCommandPolicies(ctx context.Context, req apigen.ListCommandPoliciesRequestObject) (apigen.ListCommandPoliciesResponseObject, error) {
	_, visible, allowed, err := s.commandPolicyCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListCommandPolicies404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListCommandPolicies403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	bad := apigen.ListCommandPolicies400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return bad, nil
	}
	policies, next, err := s.CommandPolicies.List(ctx, req.OrgId, deref(req.Params.Q), p)
	if errors.Is(err, iam.ErrInvalid) {
		return bad, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.CommandPolicyPage{Items: []apigen.CommandPolicy{}}
	for _, pol := range policies {
		out.Items = append(out.Items, toAPICommandPolicy(pol))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListCommandPolicies200JSONResponse(out), nil
}

type rawCreateCommandPolicy struct{ idempotency.Response }

func (r rawCreateCommandPolicy) VisitCreateCommandPolicyResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// CreateCommandPolicy implements POST /orgs/{orgId}/command-policies.
func (s *Server) CreateCommandPolicy(ctx context.Context, req apigen.CreateCommandPolicyRequestObject) (apigen.CreateCommandPolicyResponseObject, error) {
	c, visible, allowed, err := s.commandPolicyCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateCommandPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateCommandPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	in := fromAPICommandPolicy(*req.Body)
	if err := commandpolicy.Check(in); err != nil {
		return apigen.CreateCommandPolicy400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidCommandPolicyDetail(err))}, nil
	}
	resp, err := s.created(ctx, req.OrgId, c.user.ID, "createCommandPolicy", req.Params.IdempotencyKey, req.Body,
		"POLICY_NAME_TAKEN", "Policy name already in use", invalidCommandPolicy,
		func(ctx context.Context, tx pgx.Tx) (any, string, error) {
			p, err := commandpolicy.CreateTx(ctx, tx, req.OrgId, in)
			return toAPICommandPolicy(p), BasePath + "/orgs/" + req.OrgId.String() + "/command-policies/" + p.ID.String(), err
		})
	if err != nil {
		return nil, err
	}
	return rawCreateCommandPolicy{resp}, nil
}

// GetCommandPolicy implements GET /orgs/{orgId}/command-policies/{policyId}.
func (s *Server) GetCommandPolicy(ctx context.Context, req apigen.GetCommandPolicyRequestObject) (apigen.GetCommandPolicyResponseObject, error) {
	_, visible, allowed, err := s.commandPolicyCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	nf := apigen.GetCommandPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetCommandPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, err := s.CommandPolicies.Get(ctx, req.OrgId, req.PolicyId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetCommandPolicy200JSONResponse(toAPICommandPolicy(p)), nil
}

// ReplaceCommandPolicy implements PUT /orgs/{orgId}/command-policies/{policyId}.
func (s *Server) ReplaceCommandPolicy(ctx context.Context, req apigen.ReplaceCommandPolicyRequestObject) (apigen.ReplaceCommandPolicyResponseObject, error) {
	_, visible, allowed, err := s.commandPolicyCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	nf := apigen.ReplaceCommandPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ReplaceCommandPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, err := s.CommandPolicies.Replace(ctx, req.OrgId, req.PolicyId, fromAPICommandPolicy(*req.Body))
	switch {
	case errors.Is(err, iam.ErrInvalid):
		return apigen.ReplaceCommandPolicy400ApplicationProblemPlusJSONResponse{
			BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidCommandPolicyDetail(err))}, nil
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.ReplaceCommandPolicy409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("POLICY_NAME_TAKEN", "Policy name already in use")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.ReplaceCommandPolicy200JSONResponse(toAPICommandPolicy(p)), nil
}

// DeleteCommandPolicy implements DELETE /orgs/{orgId}/command-policies/{policyId}.
func (s *Server) DeleteCommandPolicy(ctx context.Context, req apigen.DeleteCommandPolicyRequestObject) (apigen.DeleteCommandPolicyResponseObject, error) {
	_, visible, allowed, err := s.commandPolicyCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	nf := apigen.DeleteCommandPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteCommandPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.CommandPolicies.Delete(ctx, req.OrgId, req.PolicyId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.DeleteCommandPolicy204Response{}, nil
}

// SimulateCommand implements POST /orgs/{orgId}/command-simulation.
func (s *Server) SimulateCommand(ctx context.Context, req apigen.SimulateCommandRequestObject) (apigen.SimulateCommandResponseObject, error) {
	_, visible, allowed, err := s.commandPolicyCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	nf := apigen.SimulateCommand404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.SimulateCommand403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	sc := commandpolicy.Scope{Protocol: "ssh", Disabled: b.IncludeDisabled != nil && *b.IncludeDisabled}
	if b.Protocol != nil {
		sc.Protocol = *b.Protocol
	}
	if b.UserId != nil {
		sc.User = *b.UserId
	}
	if b.AccountId != nil {
		sc.Account = *b.AccountId
	}
	if b.Command == "" || len(b.Command) > 4096 {
		return apigen.SimulateCommand400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("A command of 1 to 4,096 bytes.")}, nil
	}
	matches, err := s.CommandPolicies.Simulate(ctx, req.OrgId, sc, b.Command)
	if errors.Is(err, iam.ErrNotFound) {
		// An account of another organization.
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.CommandSimulationResult{Decision: "none", Matches: []apigen.CommandPolicyMatchResult{}}
	for _, m := range matches {
		out.Matches = append(out.Matches, apigen.CommandPolicyMatchResult{PolicyId: m.Policy.ID, Name: m.Policy.Name,
			Status: apigen.OrganizationStatus(m.Policy.Status), Priority: m.Policy.Priority,
			Action: apigen.CommandPolicyAction(m.Policy.Action), Pattern: m.Pattern, Decides: m.Decides})
		if m.Decides {
			out.Decision = apigen.CommandSimulationResultDecision(m.Policy.Action)
		}
	}
	return apigen.SimulateCommand200JSONResponse(out), nil
}
