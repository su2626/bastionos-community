// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
)

const invalidPolicy = "A policy needs a name, an effect, at least one subject and one target of the organization (at most 100 each), " +
	"known protocol names, valid networks, an IANA time zone, schedule windows with start before end, and valid_from before valid_until."

// accessCaller is inventoryCaller for access policies.
func (s *Server) accessCaller(ctx context.Context, org uuid.UUID, perm authz.Permission, write bool) (c caller, visible, allowed bool, err error) {
	if s.Access == nil {
		return c, false, false, errors.New("access policies not configured")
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

func ids(p *[]uuid.UUID) []uuid.UUID {
	if p == nil {
		return nil
	}
	return *p
}

func fromAPIPolicy(b apigen.AccessPolicyInput) (access.Input, bool) {
	in := access.Input{
		Name: b.Name, Description: deref(b.Description), Effect: string(b.Effect), TimeZone: deref(b.TimeZone),
		Users: ids(b.Subjects.Users), Groups: ids(b.Subjects.Groups),
		Nodes: ids(b.Targets.Nodes), Assets: ids(b.Targets.Assets), Accounts: ids(b.Targets.Accounts),
		Protocols: deref(b.Protocols), SourceCIDRs: deref(b.SourceCidrs), SourceRanges: deref(b.SourceRanges),
		ValidFrom: b.ValidFrom, ValidUntil: b.ValidUntil,
		Priority: deref(b.Priority), AllUsers: deref(b.AllUsers), UserFilter: fromAPIFilter(b.UserFilter),
		AllAssets: deref(b.AllAssets), AssetFilter: fromAPIFilter(b.AssetFilter), AccountNames: deref(b.AccountNames),
	}
	// Absent actions take the effect's default; an empty list is refused,
	// so that "nothing checked" never silently becomes the default.
	if b.Actions != nil && len(*b.Actions) == 0 {
		return access.Input{}, false
	}
	for _, a := range deref(b.Actions) {
		in.Actions = append(in.Actions, string(a))
	}
	if b.Status != nil {
		in.Status = string(*b.Status)
	}
	if c := b.Confirmation; c != nil {
		in.ConfirmUsers, in.ConfirmGroups = ids(c.Users), ids(c.Groups)
		if c.Minutes != nil {
			in.ConfirmMinutes = *c.Minutes
		}
	}
	for _, w := range deref(b.Schedule) {
		start, ok1 := access.ParseMinute(w.Start)
		end, ok2 := access.ParseMinute(w.End)
		if !ok1 || !ok2 {
			return access.Input{}, false
		}
		win := access.Window{Start: start, End: end}
		for _, d := range w.Days {
			wd, ok := access.ParseDay(string(d))
			if !ok {
				return access.Input{}, false
			}
			win.Days = append(win.Days, wd)
		}
		in.Schedule = append(in.Schedule, win)
	}
	return in, true
}

func toAPIPolicy(p access.Policy) apigen.AccessPolicy {
	out := apigen.AccessPolicy{
		Id: p.ID, OrgId: p.OrgID, Name: p.Name, Description: p.Description,
		Effect: apigen.PolicyEffect(p.Effect), Status: apigen.OrganizationStatus(p.Status),
		Subjects:  apigen.PolicySubjects{Users: &p.Users, Groups: &p.Groups},
		Targets:   apigen.PolicyTargets{Nodes: &p.Nodes, Assets: &p.Assets, Accounts: &p.Accounts},
		Protocols: p.Protocols, SourceCidrs: cidrStrings(p.SourceCIDRs), TimeZone: p.TimeZone,
		ValidFrom: p.ValidFrom, ValidUntil: p.ValidUntil, Schedule: []apigen.ScheduleWindow{},
		Actions: policyActions(p.Actions), CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
		Priority: p.Priority, AllUsers: p.AllUsers, UserFilter: toAPIFilter(p.UserFilter),
		AllAssets: p.AllAssets, AssetFilter: toAPIFilter(p.AssetFilter), AccountNames: names(p.AccountNames),
		SourceRanges: access.RangeStrings(p.SourceRanges),
	}
	if out.Priority == 0 {
		out.Priority = access.DefaultPriority
	}
	if p.ManagedBy != "" {
		out.ManagedBy, out.Reference = &p.ManagedBy, &p.Reference
	}
	if p.ConfirmMinutes > 0 {
		users, groups, minutes := p.ConfirmUsers, p.ConfirmGroups, p.ConfirmMinutes
		out.Confirmation = &apigen.PolicyConfirmation{Users: &users, Groups: &groups, Minutes: &minutes}
	}
	for _, w := range p.Schedule {
		days := make([]apigen.Weekday, 0, len(w.Days))
		for _, d := range w.Days {
			days = append(days, apigen.Weekday(access.DayName(d)))
		}
		out.Schedule = append(out.Schedule, apigen.ScheduleWindow{Days: days, Start: access.FormatMinute(w.Start), End: access.FormatMinute(w.End)})
	}
	return out
}

func policyActions(as []string) []apigen.PolicyAction {
	out := make([]apigen.PolicyAction, 0, len(as))
	for _, a := range as {
		out = append(out, apigen.PolicyAction(a))
	}
	return out
}

func cidrStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// ListAccessPolicies implements GET /orgs/{orgId}/access-policies.
func (s *Server) ListAccessPolicies(ctx context.Context, req apigen.ListAccessPoliciesRequestObject) (apigen.ListAccessPoliciesResponseObject, error) {
	_, visible, allowed, err := s.accessCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListAccessPolicies404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListAccessPolicies403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListAccessPolicies400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	policies, next, err := s.Access.List(ctx, req.OrgId, p)
	if err != nil {
		return nil, err
	}
	out := apigen.AccessPolicyPage{Items: []apigen.AccessPolicy{}}
	for _, pol := range policies {
		out.Items = append(out.Items, toAPIPolicy(pol))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListAccessPolicies200JSONResponse(out), nil
}

type rawCreateAccessPolicy struct{ idempotency.Response }

func (r rawCreateAccessPolicy) VisitCreateAccessPolicyResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// CreateAccessPolicy implements POST /orgs/{orgId}/access-policies.
func (s *Server) CreateAccessPolicy(ctx context.Context, req apigen.CreateAccessPolicyRequestObject) (apigen.CreateAccessPolicyResponseObject, error) {
	c, visible, allowed, err := s.accessCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateAccessPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateAccessPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	in, ok := fromAPIPolicy(*req.Body)
	if !ok {
		return apigen.CreateAccessPolicy400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidPolicy)}, nil
	}
	if own, err := s.tokenOwnAccess(ctx, req.OrgId, in.Users, in.Groups); err != nil {
		return nil, err
	} else if own {
		return apigen.CreateAccessPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: consoleOnly(ownAccessDetail)}, nil
	}
	resp, err := s.created(ctx, req.OrgId, c.user.ID, "createAccessPolicy", req.Params.IdempotencyKey, req.Body,
		"POLICY_NAME_TAKEN", "Policy name already in use", invalidPolicy,
		func(ctx context.Context, tx pgx.Tx) (any, string, error) {
			p, err := access.CreateTx(ctx, tx, req.OrgId, in)
			return toAPIPolicy(p), BasePath + "/orgs/" + req.OrgId.String() + "/access-policies/" + p.ID.String(), err
		})
	if err != nil {
		return nil, err
	}
	return rawCreateAccessPolicy{resp}, nil
}

// GetAccessPolicy implements GET /orgs/{orgId}/access-policies/{policyId}.
func (s *Server) GetAccessPolicy(ctx context.Context, req apigen.GetAccessPolicyRequestObject) (apigen.GetAccessPolicyResponseObject, error) {
	_, visible, allowed, err := s.accessCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	nf := apigen.GetAccessPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetAccessPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, err := s.Access.Get(ctx, req.OrgId, req.PolicyId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetAccessPolicy200JSONResponse(toAPIPolicy(p)), nil
}

// ReplaceAccessPolicy implements PUT /orgs/{orgId}/access-policies/{policyId}.
func (s *Server) ReplaceAccessPolicy(ctx context.Context, req apigen.ReplaceAccessPolicyRequestObject) (apigen.ReplaceAccessPolicyResponseObject, error) {
	_, visible, allowed, err := s.accessCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	nf := apigen.ReplaceAccessPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	bad := apigen.ReplaceAccessPolicy400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(invalidPolicy)}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ReplaceAccessPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	in, ok := fromAPIPolicy(*req.Body)
	if !ok {
		return bad, nil
	}
	if own, err := s.tokenOwnAccess(ctx, req.OrgId, in.Users, in.Groups); err != nil {
		return nil, err
	} else if own {
		return apigen.ReplaceAccessPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: consoleOnly(ownAccessDetail)}, nil
	}
	if own, err := s.tokenOwnPolicy(ctx, req.OrgId, req.PolicyId); err != nil {
		return nil, err
	} else if own {
		return apigen.ReplaceAccessPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: consoleOnly(ownAccessDetail)}, nil
	}
	p, err := s.Access.Replace(ctx, req.OrgId, req.PolicyId, in)
	switch {
	case errors.Is(err, iam.ErrInvalid):
		return bad, nil
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, access.ErrManaged):
		return apigen.ReplaceAccessPolicy409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("POLICY_MANAGED", "Granted by a module: delete it to revoke it")}, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.ReplaceAccessPolicy409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("POLICY_NAME_TAKEN", "Policy name already in use")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.ReplaceAccessPolicy200JSONResponse(toAPIPolicy(p)), nil
}

// DeleteAccessPolicy implements DELETE /orgs/{orgId}/access-policies/{policyId}.
func (s *Server) DeleteAccessPolicy(ctx context.Context, req apigen.DeleteAccessPolicyRequestObject) (apigen.DeleteAccessPolicyResponseObject, error) {
	_, visible, allowed, err := s.accessCaller(ctx, req.OrgId, authz.PoliciesWrite, true)
	nf := apigen.DeleteAccessPolicy404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteAccessPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if own, err := s.tokenOwnPolicy(ctx, req.OrgId, req.PolicyId); err != nil {
		return nil, err
	} else if own {
		return apigen.DeleteAccessPolicy403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: consoleOnly(ownAccessDetail)}, nil
	}
	err = s.Access.Delete(ctx, req.OrgId, req.PolicyId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.DeleteAccessPolicy204Response{}, nil
}

// SimulateAccess implements POST /orgs/{orgId}/access-simulation.
func (s *Server) SimulateAccess(ctx context.Context, req apigen.SimulateAccessRequestObject) (apigen.SimulateAccessResponseObject, error) {
	_, visible, allowed, err := s.accessCaller(ctx, req.OrgId, authz.PoliciesRead, false)
	nf := apigen.SimulateAccess404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.SimulateAccess403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	r := access.Request{User: req.Body.UserId, Account: req.Body.AccountId, Protocol: req.Body.Protocol, At: time.Now().UTC()}
	if req.Body.At != nil {
		r.At = req.Body.At.UTC()
	}
	if req.Body.SourceIp != nil {
		ip, err := netip.ParseAddr(*req.Body.SourceIp)
		if err != nil {
			return apigen.SimulateAccess400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid source_ip.")}, nil
		}
		r.SourceIP = ip
	}
	d, err := s.Access.Decide(ctx, req.OrgId, r)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.AccessDecision{Decision: apigen.AccessDecisionDecisionDeny, Reason: apigen.AccessDecisionReason(d.Reason),
		Actions: policyActions(d.Actions), PolicyIds: d.Policies}
	if d.Allowed {
		out.Decision = apigen.AccessDecisionDecisionAllow
	}
	if c := d.Confirm; c != nil {
		users, groups, minutes := c.Users, c.Groups, c.Minutes
		out.Confirmation = &apigen.PolicyConfirmation{Users: &users, Groups: &groups, Minutes: &minutes}
	}
	return apigen.SimulateAccess200JSONResponse(out), nil
}
