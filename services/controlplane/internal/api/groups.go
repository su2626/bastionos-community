// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/idempotency"
)

func toAPIGroup(g iam.Group) apigen.Group {
	return apigen.Group{
		Id: g.ID, OrgId: g.OrgID, Name: g.Name, Description: g.Description,
		Status: apigen.OrganizationStatus(g.Status), CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt,
	}
}

type rawCreateGroup struct{ idempotency.Response }

func (r rawCreateGroup) VisitCreateGroupResponse(w http.ResponseWriter) error {
	return writeRaw(w, r.Response)
}

// groups reports whether the caller sees the organization, and
// whether it holds the read or write permission on its groups.
func (c caller) groups(write bool) (visible, allowed bool) {
	if write {
		return c.visible(), c.may(authz.GroupsWrite, authz.InstallOrgsWrite)
	}
	return c.visible(), c.may(authz.GroupsRead, authz.InstallOrgsRead)
}

// roleGroupDenied reports whether the caller is refused a change to who
// holds the roles of a group: its members, or whether it is active. A
// group that holds a role gives that role to its members, so the change
// needs roles:write on top of groups:write (ADR-0044); otherwise managing
// groups would be a way to become an administrator.
func (s *Server) roleGroupDenied(ctx context.Context, c caller, org, group uuid.UUID) (bool, error) {
	if c.may(authz.RolesWrite, authz.InstallOrgsWrite) {
		return false, nil
	}
	return s.Authz.GroupHoldsRole(ctx, org, group)
}

// ListGroups implements GET /orgs/{orgId}/groups.
func (s *Server) ListGroups(ctx context.Context, req apigen.ListGroupsRequestObject) (apigen.ListGroupsResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	switch visible, allowed := c.groups(false); {
	case !visible:
		return apigen.ListGroups404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListGroups403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListGroups400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	groups, next, err := s.IAM.ListGroups(ctx, req.OrgId, p, strings.TrimSpace(deref(req.Params.Q)))
	if err != nil {
		return nil, err
	}
	out := apigen.GroupPage{Items: []apigen.Group{}}
	for _, g := range groups {
		out.Items = append(out.Items, toAPIGroup(g))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListGroups200JSONResponse(out), nil
}

// CreateGroup implements POST /orgs/{orgId}/groups.
func (s *Server) CreateGroup(ctx context.Context, req apigen.CreateGroupRequestObject) (apigen.CreateGroupResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	switch visible, allowed := c.groups(true); {
	case !visible:
		return apigen.CreateGroup404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateGroup403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	key := ""
	if req.Params.IdempotencyKey != nil {
		key = *req.Params.IdempotencyKey
	}
	reqBody, _ := json.Marshal(req.Body)
	resp, _, err := s.Idempotency.Do(ctx, req.OrgId, c.user.ID, "createGroup", key, reqBody, func(ctx context.Context, tx pgx.Tx) (idempotency.Response, error) {
		create := iam.GroupCreate{Name: req.Body.Name}
		if req.Body.Description != nil {
			create.Description = *req.Body.Description
		}
		g, err := iam.CreateGroupTx(ctx, tx, req.OrgId, create)
		switch {
		case errors.Is(err, iam.ErrConflict):
			return problemResponse(newProblem(http.StatusConflict, "GROUP_NAME_TAKEN", "Group name already in use", "")), nil
		case errors.Is(err, iam.ErrInvalid):
			return problemResponse(newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Invalid name or description.")), nil
		case errors.Is(err, iam.ErrNotFound):
			// An installation administrator sees every organization ID,
			// including ones that do not exist.
			return problemResponse(errNotFound), nil
		case err != nil:
			return idempotency.Response{}, err
		}
		body, err := json.Marshal(toAPIGroup(g))
		return idempotency.Response{Status: http.StatusCreated, Body: body,
			Location: BasePath + "/orgs/" + req.OrgId.String() + "/groups/" + g.ID.String()}, err
	})
	if errors.Is(err, idempotency.ErrKeyReused) {
		return rawCreateGroup{problemResponse(newProblem(http.StatusConflict, "IDEMPOTENCY_KEY_REUSED",
			"Idempotency key reused", "This key was used for a different request."))}, nil
	} else if err != nil {
		return nil, err
	}
	return rawCreateGroup{resp}, nil
}

// GetGroup implements GET /orgs/{orgId}/groups/{groupId}.
func (s *Server) GetGroup(ctx context.Context, req apigen.GetGroupRequestObject) (apigen.GetGroupResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.GetGroup404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch visible, allowed := c.groups(false); {
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetGroup403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	g, err := s.IAM.GetGroup(ctx, req.OrgId, req.GroupId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetGroup200JSONResponse(toAPIGroup(g)), nil
}

// UpdateGroup implements PATCH /orgs/{orgId}/groups/{groupId}.
func (s *Server) UpdateGroup(ctx context.Context, req apigen.UpdateGroupRequestObject) (apigen.UpdateGroupResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.UpdateGroup404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch visible, allowed := c.groups(true); {
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateGroup403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	up := iam.GroupUpdate{Name: req.Body.Name, Description: req.Body.Description}
	if req.Body.Status != nil {
		st := string(*req.Body.Status)
		up.Status = &st
		if denied, err := s.roleGroupDenied(ctx, c, req.OrgId, req.GroupId); err != nil {
			return nil, err
		} else if denied {
			return apigen.UpdateGroup403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
		}
		// Made active again, the group gives its roles back to its members.
		if st == iam.StatusActive {
			if denied, err := s.tokenGroupDenied(ctx, c, req.OrgId, req.GroupId); err != nil {
				return nil, err
			} else if denied {
				return apigen.UpdateGroup403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: browserOnlyForbidden()}, nil
			}
		}
	}
	g, err := s.IAM.UpdateGroup(ctx, req.OrgId, req.GroupId, up)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.UpdateGroup409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("GROUP_NAME_TAKEN", "Group name already in use")}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateGroup400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid name, description or status.")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateGroup200JSONResponse(toAPIGroup(g)), nil
}

// ListGroupMembers implements GET /orgs/{orgId}/groups/{groupId}/members.
func (s *Server) ListGroupMembers(ctx context.Context, req apigen.ListGroupMembersRequestObject) (apigen.ListGroupMembersResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.ListGroupMembers404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch visible, allowed := c.groups(false); {
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ListGroupMembers403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if _, err := s.IAM.GetGroup(ctx, req.OrgId, req.GroupId); errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	ms, err := s.IAM.ListGroupMembers(ctx, req.OrgId, req.GroupId)
	if err != nil {
		return nil, err
	}
	out := apigen.GroupMembershipList{Items: []apigen.GroupMembership{}}
	for _, m := range ms {
		out.Items = append(out.Items, apigen.GroupMembership{UserId: m.UserID, Source: apigen.GroupMembershipSource(m.Source), CreatedAt: m.CreatedAt})
	}
	return apigen.ListGroupMembers200JSONResponse(out), nil
}

// AddGroupMember implements PUT /orgs/{orgId}/groups/{groupId}/members/{userId}.
func (s *Server) AddGroupMember(ctx context.Context, req apigen.AddGroupMemberRequestObject) (apigen.AddGroupMemberResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.AddGroupMember404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch visible, allowed := c.groups(true); {
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.AddGroupMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if denied, err := s.roleGroupDenied(ctx, c, req.OrgId, req.GroupId); err != nil {
		return nil, err
	} else if denied {
		return apigen.AddGroupMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	// A token gives no role that holds more than it does (ADR-0141), by a
	// group either.
	if denied, err := s.tokenGroupDenied(ctx, c, req.OrgId, req.GroupId); err != nil {
		return nil, err
	} else if denied {
		return apigen.AddGroupMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: browserOnlyForbidden()}, nil
	}
	// A user outside the organization or a group of another one violates a
	// foreign key: reported as not found.
	err = s.IAM.AddGroupMember(ctx, req.OrgId, req.GroupId, req.UserId, iam.MembershipManual)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.AddGroupMember204Response{}, nil
}

// RemoveGroupMember implements DELETE /orgs/{orgId}/groups/{groupId}/members/{userId}.
func (s *Server) RemoveGroupMember(ctx context.Context, req apigen.RemoveGroupMemberRequestObject) (apigen.RemoveGroupMemberResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.RemoveGroupMember404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch visible, allowed := c.groups(true); {
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.RemoveGroupMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if denied, err := s.roleGroupDenied(ctx, c, req.OrgId, req.GroupId); err != nil {
		return nil, err
	} else if denied {
		return apigen.RemoveGroupMember403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.IAM.RemoveGroupMember(ctx, req.OrgId, req.GroupId, req.UserId, iam.MembershipManual)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.RemoveGroupMember204Response{}, nil
}
