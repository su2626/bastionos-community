// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Custom roles (ADR-0045): read with roles:read, defined with roles:write,
// which no custom role may hold.

func toAPICustomRole(r authz.CustomRole) apigen.CustomRole {
	out := apigen.CustomRole{
		Id: r.ID, OrgId: r.OrgID, Name: r.Name, Description: r.Description, Permissions: []string{},
		Bindings: r.Bindings, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
	for _, p := range r.Permissions {
		out.Permissions = append(out.Permissions, string(p))
	}
	return out
}

func toPermissions(in []string) []authz.Permission {
	out := make([]authz.Permission, len(in))
	for i, p := range in {
		out[i] = authz.Permission(p)
	}
	return out
}

const customRoleInvalid = "Give a name of 1 to 100 characters and at least one permission among the assignable ones."

// ListCustomRoles implements GET /orgs/{orgId}/roles.
func (s *Server) ListCustomRoles(ctx context.Context, req apigen.ListCustomRolesRequestObject) (apigen.ListCustomRolesResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.ListCustomRoles404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	if !c.may(authz.RolesRead, authz.InstallOrgsRead) {
		return apigen.ListCustomRoles403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	list, err := s.Authz.CustomRoles(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	counts, err := s.Authz.RoleCounts(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	out := apigen.CustomRoleList{Items: []apigen.CustomRole{}, AssignablePermissions: []string{}, BuiltIn: []apigen.BuiltInRole{}}
	for _, r := range authz.Roles() {
		b := apigen.BuiltInRole{Role: apigen.Role(r), Permissions: []string{}, Bindings: counts[r]}
		for _, p := range authz.RolePermissions(r, req.OrgId == store.SystemOrgID) {
			b.Permissions = append(b.Permissions, string(p))
		}
		out.BuiltIn = append(out.BuiltIn, b)
	}
	for _, r := range list {
		out.Items = append(out.Items, toAPICustomRole(r))
	}
	for _, p := range authz.AssignablePermissions() {
		out.AssignablePermissions = append(out.AssignablePermissions, string(p))
	}
	return apigen.ListCustomRoles200JSONResponse(out), nil
}

// CreateCustomRole implements POST /orgs/{orgId}/roles.
func (s *Server) CreateCustomRole(ctx context.Context, req apigen.CreateCustomRoleRequestObject) (apigen.CreateCustomRoleResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	if !c.visible() {
		return apigen.CreateCustomRole404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	if !c.may(authz.RolesWrite, authz.InstallOrgsWrite) {
		return apigen.CreateCustomRole403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	description := ""
	if req.Body.Description != nil {
		description = *req.Body.Description
	}
	r, err := s.CustomRoles.CreateCustomRole(ctx, req.OrgId, req.Body.Name, description, toPermissions(req.Body.Permissions), c.user.ID)
	switch {
	case errors.Is(err, authz.ErrInvalid):
		return apigen.CreateCustomRole400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(customRoleInvalid)}, nil
	case errors.Is(err, authz.ErrNameTaken):
		return apigen.CreateCustomRole409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ROLE_NAME_TAKEN", "Role name already in use")}, nil
	case errors.Is(err, authz.ErrTooMany):
		return apigen.CreateCustomRole409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ROLE_LIMIT", "The organization has its 200 custom roles")}, nil
	case err != nil:
		return nil, err
	}
	s.Log.Info("custom role created", "org_id", req.OrgId, "role_id", r.ID, "by", c.user.ID)
	return apigen.CreateCustomRole201JSONResponse(toAPICustomRole(r)), nil
}

// UpdateCustomRole implements PATCH /orgs/{orgId}/roles/{roleId}.
func (s *Server) UpdateCustomRole(ctx context.Context, req apigen.UpdateCustomRoleRequestObject) (apigen.UpdateCustomRoleResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.UpdateCustomRole404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	if !c.may(authz.RolesWrite, authz.InstallOrgsWrite) {
		return apigen.UpdateCustomRole403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	up := authz.CustomRoleUpdate{Name: req.Body.Name, Description: req.Body.Description}
	if req.Body.Permissions != nil {
		perms := toPermissions(*req.Body.Permissions)
		up.Permissions = &perms
		// The new permissions reach at once everyone the role is bound
		// to: a token gives only what it holds (ADR-0141).
		if tokenGrantDenied(ctx, c, perms) {
			return apigen.UpdateCustomRole403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: browserOnlyForbidden()}, nil
		}
	}
	r, err := s.CustomRoles.UpdateCustomRole(ctx, req.OrgId, req.RoleId, up)
	switch {
	case errors.Is(err, authz.ErrNotFound):
		return nf, nil
	case errors.Is(err, authz.ErrInvalid):
		return apigen.UpdateCustomRole400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(customRoleInvalid)}, nil
	case errors.Is(err, authz.ErrNameTaken):
		return apigen.UpdateCustomRole409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ROLE_NAME_TAKEN", "Role name already in use")}, nil
	case err != nil:
		return nil, err
	}
	s.Log.Info("custom role updated", "org_id", req.OrgId, "role_id", r.ID, "by", c.user.ID)
	return apigen.UpdateCustomRole200JSONResponse(toAPICustomRole(r)), nil
}

// DeleteCustomRole implements DELETE /orgs/{orgId}/roles/{roleId}.
func (s *Server) DeleteCustomRole(ctx context.Context, req apigen.DeleteCustomRoleRequestObject) (apigen.DeleteCustomRoleResponseObject, error) {
	c, err := s.caller(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	nf := apigen.DeleteCustomRole404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if !c.visible() {
		return nf, nil
	}
	if !c.may(authz.RolesWrite, authz.InstallOrgsWrite) {
		return apigen.DeleteCustomRole403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	switch err := s.Authz.DeleteCustomRole(ctx, req.OrgId, req.RoleId); {
	case errors.Is(err, authz.ErrNotFound):
		return nf, nil
	case errors.Is(err, authz.ErrInUse):
		return apigen.DeleteCustomRole409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict("ROLE_IN_USE", "Role still bound to a member or a group")}, nil
	case err != nil:
		return nil, err
	}
	s.Log.Info("custom role deleted", "org_id", req.OrgId, "role_id", req.RoleId, "by", c.user.ID)
	return apigen.DeleteCustomRole204Response{}, nil
}
