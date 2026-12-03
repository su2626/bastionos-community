// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/base64"
	"errors"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Supervision scopes (ADR-0069): who oversees whom. Links are read with
// roles:read and changed with roles:write, like role bindings: they
// decide whose sessions a supervisor sees.

func toAPISupervisionLink(l authz.SupervisionLink) apigen.SupervisionLink {
	party := func(user, group uuid.UUID, name string) apigen.SupervisionParty {
		p := apigen.SupervisionParty{Kind: "organization"}
		switch {
		case user != uuid.Nil:
			p.Kind, p.Id = "user", &user
		case group != uuid.Nil:
			p.Kind, p.Id = "group", &group
		default:
			return p
		}
		p.Name = &name
		return p
	}
	return apigen.SupervisionLink{Id: l.ID, OrgId: l.OrgID, CreatedAt: l.CreatedAt,
		Supervisor: party(l.SupervisorUser, l.SupervisorGroup, l.SupervisorName),
		Target:     party(l.User, l.Group, l.TargetName)}
}

// ListSupervisionLinks implements GET /orgs/{orgId}/supervision-links.
func (s *Server) ListSupervisionLinks(ctx context.Context, req apigen.ListSupervisionLinksRequestObject) (apigen.ListSupervisionLinksResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.ListSupervisionLinks404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	if !c.may(authz.RolesRead, authz.InstallOrgsRead) {
		return apigen.ListSupervisionLinks403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListSupervisionLinks400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	links, more, err := s.Authz.ListSupervisionLinks(ctx, req.OrgId,
		authz.LinkFilter{Subject: deref(req.Params.SubjectId), Query: deref(req.Params.Q)}, p.After, p.Limit)
	if errors.Is(err, authz.ErrInvalid) {
		return apigen.ListSupervisionLinks400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("q holds at most 200 characters.")}, nil
	} else if err != nil {
		return nil, err
	}
	out := apigen.SupervisionLinkPage{Items: []apigen.SupervisionLink{}}
	for _, l := range links {
		out.Items = append(out.Items, toAPISupervisionLink(l))
	}
	if more {
		next := iam.EncodeCursor(links[len(links)-1].ID)
		out.NextCursor = &next
	}
	return apigen.ListSupervisionLinks200JSONResponse(out), nil
}

// CreateSupervisionLink implements POST /orgs/{orgId}/supervision-links.
func (s *Server) CreateSupervisionLink(ctx context.Context, req apigen.CreateSupervisionLinkRequestObject) (apigen.CreateSupervisionLinkResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.CreateSupervisionLink404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	if !c.may(authz.RolesWrite, authz.InstallOrgsWrite) {
		return apigen.CreateSupervisionLink403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	bad := apigen.CreateSupervisionLink400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
		"Name one supervisor (supervisor_user_id or supervisor_group_id) and one target (user_id, group_id or whole_org), not the supervisor itself.")}
	if req.Body == nil {
		return bad, nil
	}
	b := req.Body
	if b.WholeOrg != nil && !*b.WholeOrg {
		return bad, nil
	}
	l, err := s.SupervisionLinks.AddSupervisionLink(ctx, req.OrgId, authz.SupervisionLink{
		SupervisorUser: deref(b.SupervisorUserId), SupervisorGroup: deref(b.SupervisorGroupId),
		User: deref(b.UserId), Group: deref(b.GroupId), WholeOrg: deref(b.WholeOrg)}, c.user.ID)
	switch {
	case errors.Is(err, authz.ErrInvalid):
		return bad, nil
	case errors.Is(err, authz.ErrNotFound):
		return nf, nil
	case errors.Is(err, authz.ErrConflict):
		return apigen.CreateSupervisionLink409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"ALREADY_LINKED", "This supervisor already oversees this target")}, nil
	case errors.Is(err, authz.ErrTooManyLinks):
		return apigen.CreateSupervisionLink409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"TOO_MANY_LINKS", "The organization holds as many supervision links as it may; oversee groups rather than members one by one")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateSupervisionLink201JSONResponse(toAPISupervisionLink(l)), nil
}

// DeleteSupervisionLink implements DELETE /orgs/{orgId}/supervision-links/{linkId}.
func (s *Server) DeleteSupervisionLink(ctx context.Context, req apigen.DeleteSupervisionLinkRequestObject) (apigen.DeleteSupervisionLinkResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.DeleteSupervisionLink404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	if !c.may(authz.RolesWrite, authz.InstallOrgsWrite) {
		return apigen.DeleteSupervisionLink403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if err := s.Authz.RemoveSupervisionLink(ctx, req.OrgId, req.LinkId); errors.Is(err, authz.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.DeleteSupervisionLink204Response{}, nil
}

// GetSupervisionScope implements GET /orgs/{orgId}/supervision-scope.
func (s *Server) GetSupervisionScope(ctx context.Context, req apigen.GetSupervisionScopeRequestObject) (apigen.GetSupervisionScopeResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.GetSupervisionScope404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	bad := func(detail string) (apigen.GetSupervisionScopeResponseObject, error) {
		return apigen.GetSupervisionScope400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(detail)}, nil
	}
	var scope authz.Scope
	if id := deref(req.Params.UserId); id != uuid.Nil && id != c.user.ID {
		if !c.may(authz.RolesRead, authz.InstallOrgsRead) {
			return apigen.GetSupervisionScope403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
		}
		if _, err := s.IAM.GetMember(ctx, req.OrgId, id); errors.Is(err, iam.ErrNotFound) {
			return nf, nil
		} else if err != nil {
			return nil, err
		}
		// An installation administrator or auditor sees every organization.
		u, err := s.IAM.GetUser(ctx, id)
		if err != nil {
			return nil, err
		}
		install, err := s.Authz.Permissions(ctx, store.SystemOrgID, u)
		if err != nil {
			return nil, err
		}
		if install.Has(authz.InstallOrgsRead) {
			scope = authz.Everyone
		} else if scope, err = s.Authz.Oversight(ctx, req.OrgId, id); err != nil {
			return nil, err
		}
	} else if scope, err = s.oversight(ctx, req.OrgId, c); err != nil {
		return nil, err
	}
	after := ""
	if cur := req.Params.Cursor; cur != nil {
		b, err := base64.RawURLEncoding.DecodeString(*cur)
		if err != nil || len(b) == 0 || len(b) > 256 || !utf8.Valid(b) {
			return bad("Invalid cursor.")
		}
		after = string(b)
	}
	users, more, total, err := s.Authz.Overseen(ctx, req.OrgId, scope, deref(req.Params.Q), after, deref(req.Params.Limit))
	if errors.Is(err, authz.ErrInvalid) {
		return bad("q holds at most 200 characters.")
	} else if err != nil {
		return nil, err
	}
	out := apigen.SupervisionScope{All: scope.All, Total: total}
	out.Items = make([]struct {
		DisplayName string                    `json:"display_name"`
		Id          apigen.UUID               `json:"id"`
		Status      apigen.OrganizationStatus `json:"status"`
		Username    string                    `json:"username"`
	}, len(users))
	for i, u := range users {
		out.Items[i].Id, out.Items[i].Username, out.Items[i].DisplayName = u.ID, u.Username, u.DisplayName
		out.Items[i].Status = apigen.OrganizationStatus(u.Status)
	}
	if more {
		next := base64.RawURLEncoding.EncodeToString([]byte(users[len(users)-1].Username))
		out.NextCursor = &next
	}
	return apigen.GetSupervisionScope200JSONResponse(out), nil
}
