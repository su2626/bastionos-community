// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Users are global to the installation (ADR-0004): reading or changing
// them takes an installation permission, held through the system
// organization.

// ListUsers implements GET /users.
func (s *Server) ListUsers(ctx context.Context, req apigen.ListUsersRequestObject) (apigen.ListUsersResponseObject, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallUsersRead) {
		return apigen.ListUsers403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, ok := page(req.Params.Limit, req.Params.Cursor)
	if !ok {
		return apigen.ListUsers400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid cursor.")}, nil
	}
	q := ""
	if req.Params.Q != nil {
		q = *req.Params.Q
	}
	users, next, err := s.IAM.ListUsers(ctx, p, statusFilter(req.Params.Status), q)
	if errors.Is(err, iam.ErrInvalid) {
		return apigen.ListUsers400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid status filter.")}, nil
	}
	if err != nil {
		return nil, err
	}
	out := apigen.UserPage{Items: []apigen.User{}}
	for _, u := range users {
		out.Items = append(out.Items, toAPIUser(u))
	}
	if next != "" {
		out.NextCursor = &next
	}
	return apigen.ListUsers200JSONResponse(out), nil
}

// GetUser implements GET /users/{userId}.
func (s *Server) GetUser(ctx context.Context, req apigen.GetUserRequestObject) (apigen.GetUserResponseObject, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallUsersRead) {
		return apigen.GetUser403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	u, err := s.IAM.GetUser(ctx, req.UserId)
	if errors.Is(err, iam.ErrNotFound) {
		return apigen.GetUser404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	if err != nil {
		return nil, err
	}
	return apigen.GetUser200JSONResponse(toAPIUser(u)), nil
}

// ListUserOrganizations implements GET /users/{userId}/organizations.
func (s *Server) ListUserOrganizations(ctx context.Context, req apigen.ListUserOrganizationsRequestObject) (apigen.ListUserOrganizationsResponseObject, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallUsersRead) {
		return apigen.ListUserOrganizations403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if _, err := s.IAM.GetUser(ctx, req.UserId); errors.Is(err, iam.ErrNotFound) {
		return apigen.ListUserOrganizations404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	} else if err != nil {
		return nil, err
	}
	ids, err := s.IAM.UserOrganizations(ctx, req.UserId)
	if err != nil {
		return nil, err
	}
	out := apigen.UserOrganizationList{Items: []apigen.UserOrganization{}}
	for _, id := range ids {
		o, err := s.IAM.GetOrganization(ctx, id)
		if errors.Is(err, iam.ErrNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		direct, viaGroups, err := s.Authz.UserRoles(ctx, id, req.UserId)
		if err != nil {
			return nil, err
		}
		custom, groupCustom, err := s.Authz.UserCustomRoles(ctx, id, req.UserId)
		if err != nil {
			return nil, err
		}
		item := apigen.UserOrganization{
			Organization: toAPIOrg(o), Roles: []apigen.Role{}, GroupRoles: []apigen.Role{},
			CustomRoles: append([]string{}, custom...), GroupCustomRoles: append([]string{}, groupCustom...),
		}
		for _, r := range direct {
			item.Roles = append(item.Roles, apigen.Role(r))
		}
		for _, r := range viaGroups {
			item.GroupRoles = append(item.GroupRoles, apigen.Role(r))
		}
		out.Items = append(out.Items, item)
	}
	slices.SortFunc(out.Items, func(a, b apigen.UserOrganization) int {
		return strings.Compare(a.Organization.Slug, b.Organization.Slug)
	})
	return apigen.ListUserOrganizations200JSONResponse(out), nil
}

var errSelfDisableProblem = newProblem(http.StatusConflict, "SELF_DISABLE",
	"You cannot disable your own account", "Ask another administrator.")

// UpdateUser implements PATCH /users/{userId}.
func (s *Server) UpdateUser(ctx context.Context, req apigen.UpdateUserRequestObject) (apigen.UpdateUserResponseObject, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallUsersWrite) {
		return apigen.UpdateUser403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	up := iam.UserUpdate{DisplayName: req.Body.DisplayName, Email: req.Body.Email}
	if req.Body.Status != nil {
		st := string(*req.Body.Status)
		up.Status = &st
		if st == iam.StatusDisabled && req.UserId == c.user.ID {
			return apigen.UpdateUser409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(errSelfDisableProblem)}, nil
		}
	}
	u, err := s.IAM.UpdateUser(ctx, req.UserId, up)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return apigen.UpdateUser404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case errors.Is(err, iam.ErrLastAdmin):
		return apigen.UpdateUser409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: apigen.ConflictApplicationProblemPlusJSONResponse(errLastAdminProblem)}, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateUser400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Invalid display name, e-mail or status.")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateUser200JSONResponse(toAPIUser(u)), nil
}
