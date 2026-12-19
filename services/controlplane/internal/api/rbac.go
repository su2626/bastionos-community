// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
)

func toAPIBinding(b authz.Binding) apigen.RoleBinding {
	out := apigen.RoleBinding{Id: b.ID, OrgId: b.OrgID}
	if b.CustomRoleID != uuid.Nil {
		id := b.CustomRoleID
		out.CustomRoleId = &id
	} else {
		role := apigen.Role(b.Role)
		out.Role = &role
	}
	if b.UserID != uuid.Nil {
		id := b.UserID
		out.UserId = &id
	}
	if b.GroupID != uuid.Nil {
		id := b.GroupID
		out.GroupId = &id
	}
	return out
}

// visible reports whether the caller may see the organization at all.
func (c caller) visible() bool {
	return !c.missing && c.may(authz.OrgRead, authz.InstallOrgsRead)
}

// GetMyPermissions implements GET /orgs/{orgId}/permissions.
func (s *Server) GetMyPermissions(ctx context.Context, req apigen.GetMyPermissionsRequestObject) (apigen.GetMyPermissionsResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.GetMyPermissions404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)}, nil
	}
	perms := []string{}
	for p := range c.inOrg {
		perms = append(perms, string(p))
	}
	for p := range c.installer {
		if !c.inOrg.Has(p) && len(p) > len("installation:") && p[:len("installation:")] == "installation:" {
			perms = append(perms, string(p))
		}
	}
	slices.Sort(perms)
	return apigen.GetMyPermissions200JSONResponse{Permissions: perms}, nil
}

// ListRoleBindings implements GET /orgs/{orgId}/role-bindings.
func (s *Server) ListRoleBindings(ctx context.Context, req apigen.ListRoleBindingsRequestObject) (apigen.ListRoleBindingsResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.ListRoleBindings404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)}, nil
	}
	if !c.may(authz.RolesRead, authz.InstallOrgsRead) {
		return apigen.ListRoleBindings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(errForbidden)}, nil
	}
	list, err := s.Authz.Bindings(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	out := apigen.RoleBindingList{Items: []apigen.RoleBinding{}}
	for _, b := range list {
		out.Items = append(out.Items, toAPIBinding(b))
	}
	return apigen.ListRoleBindings200JSONResponse(out), nil
}

// CreateRoleBinding implements POST /orgs/{orgId}/role-bindings.
func (s *Server) CreateRoleBinding(ctx context.Context, req apigen.CreateRoleBindingRequestObject) (apigen.CreateRoleBindingResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	notFound := apigen.CreateRoleBinding404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)}
	if !c.visible() {
		return notFound, nil
	}
	if !c.may(authz.RolesWrite, authz.InstallOrgsWrite) {
		return apigen.CreateRoleBinding403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(errForbidden)}, nil
	}
	var user, group uuid.UUID
	if req.Body.UserId != nil {
		user = *req.Body.UserId
	}
	if req.Body.GroupId != nil {
		group = *req.Body.GroupId
	}
	// A token binds no role that holds more than it does (ADR-0141).
	if (req.Body.Role == nil) != (req.Body.CustomRoleId == nil) {
		var role authz.Role
		var custom uuid.UUID
		if req.Body.Role != nil {
			role = authz.Role(*req.Body.Role)
		} else {
			custom = *req.Body.CustomRoleId
		}
		if denied, err := s.tokenBindDenied(ctx, c, req.OrgId, role, custom); err != nil {
			return nil, err
		} else if denied {
			return apigen.CreateRoleBinding403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: browserOnlyForbidden()}, nil
		}
	}
	var b authz.Binding
	switch {
	case (req.Body.Role == nil) == (req.Body.CustomRoleId == nil):
		err = authz.ErrInvalid
	case req.Body.CustomRoleId != nil:
		b, err = s.Authz.BindCustom(ctx, req.OrgId, *req.Body.CustomRoleId, user, group, c.user.ID)
	default:
		b, err = s.Authz.Bind(ctx, req.OrgId, authz.Role(*req.Body.Role), user, group, c.user.ID)
	}
	switch {
	case errors.Is(err, authz.ErrNotFound):
		return notFound, nil
	case errors.Is(err, authz.ErrConflict):
		return apigen.CreateRoleBinding409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(
			newProblem(http.StatusConflict, "ALREADY_BOUND", "Role already bound to this subject", ""))}, nil
	case errors.Is(err, authz.ErrExternal):
		return apigen.CreateRoleBinding409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(
			newProblem(http.StatusConflict, "MEMBER_EXTERNAL", "The member is external", "An external member holds no role (ADR-0043)."))}, nil
	case errors.Is(err, authz.ErrInvalid):
		return apigen.CreateRoleBinding400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: apigen.BadRequestApplicationProblemPlusJSONResponse(
			newProblem(http.StatusBadRequest, "VALIDATION_FAILED", "Invalid request", "Give exactly one of role and custom_role_id, and exactly one of user_id and group_id."))}, nil
	case err != nil:
		return nil, err
	}
	s.Log.Info("role bound", "org_id", req.OrgId, "role", b.Role, "custom_role_id", b.CustomRoleID, "user_id", user, "group_id", group, "binding_id", b.ID, "by", c.user.ID)
	return apigen.CreateRoleBinding201JSONResponse(toAPIBinding(b)), nil
}

// DeleteRoleBinding implements DELETE /orgs/{orgId}/role-bindings/{bindingId}.
func (s *Server) DeleteRoleBinding(ctx context.Context, req apigen.DeleteRoleBindingRequestObject) (apigen.DeleteRoleBindingResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	notFound := apigen.DeleteRoleBinding404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: apigen.NotFoundApplicationProblemPlusJSONResponse(errNotFound)}
	if !c.visible() {
		return notFound, nil
	}
	if !c.may(authz.RolesWrite, authz.InstallOrgsWrite) {
		return apigen.DeleteRoleBinding403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(errForbidden)}, nil
	}
	switch err := s.Authz.Unbind(ctx, req.OrgId, req.BindingId); {
	case errors.Is(err, authz.ErrNotFound):
		return notFound, nil
	case errors.Is(err, authz.ErrLastAdmin):
		return apigen.DeleteRoleBinding409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(
			newProblem(http.StatusConflict, "LAST_ADMIN", "Last installation administrator", "Bind org_admin to another active user of the system organization first."))}, nil
	case err != nil:
		return nil, err
	}
	s.Log.Info("role unbound", "org_id", req.OrgId, "binding_id", req.BindingId, "by", c.user.ID)
	return apigen.DeleteRoleBinding204Response{}, nil
}
