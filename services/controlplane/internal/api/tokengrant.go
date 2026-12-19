// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// What an API token may hand out (ADR-0141, decision 7). Setting another
// member's password is closed to tokens in the contract
// (x-bastionos-browser-only). Granting is closed here, role by role: a
// token gives a role only when it holds every permission of that role, and
// never roles:write. Otherwise a script could make itself an account that
// signs in to the console and does there what tokens are refused, the
// export of secrets first.

// withToken reports whether the request was made with an API token.
func withToken(ctx context.Context) bool {
	_, ok := authz.TokenScopeFrom(ctx)
	return ok
}

// browserOnlyForbidden is the answer of an operation closed to tokens,
// for the handlers that close only a part of theirs.
func browserOnlyForbidden() apigen.ForbiddenApplicationProblemPlusJSONResponse {
	return apigen.ForbiddenApplicationProblemPlusJSONResponse(errBrowserOnly)
}

// holds returns what the caller holds for a grant in the organization:
// their permissions there and those of the installation.
func (c caller) holds() authz.Set {
	out := authz.Set{}
	for p := range c.inOrg {
		out[p] = struct{}{}
	}
	for p := range c.installer {
		out[p] = struct{}{}
	}
	return out
}

// tokenGrantDenied reports whether a request made with a token is refused
// the permissions perms for someone else.
func tokenGrantDenied(ctx context.Context, c caller, perms []authz.Permission) bool {
	return !authz.TokenMayGrant(ctx, c.holds(), perms)
}

// tokenBindDenied reports whether a request made with a token is refused
// the binding of a built-in role (role) or of a custom one (custom) in
// org. An unknown custom role is not refused here: binding it answers 404.
func (s *Server) tokenBindDenied(ctx context.Context, c caller, org uuid.UUID, role authz.Role, custom uuid.UUID) (bool, error) {
	if !withToken(ctx) {
		return false, nil
	}
	if custom == uuid.Nil {
		return !authz.TokenMayBind(ctx, c.holds(), role, org == store.SystemOrgID), nil
	}
	roles, err := s.Authz.CustomRoles(ctx, org)
	if err != nil {
		return false, err
	}
	for _, r := range roles {
		if r.ID == custom {
			return tokenGrantDenied(ctx, c, r.Permissions), nil
		}
	}
	return false, nil
}

// tokenGroupDenied reports whether a request made with a token is refused
// a change that gives the roles of group to someone: a new member, or the
// group made active again.
func (s *Server) tokenGroupDenied(ctx context.Context, c caller, org, group uuid.UUID) (bool, error) {
	if !withToken(ctx) {
		return false, nil
	}
	bindings, err := s.Authz.Bindings(ctx, org)
	if err != nil {
		return false, err
	}
	for _, b := range bindings {
		if b.GroupID != group {
			continue
		}
		if denied, err := s.tokenBindDenied(ctx, c, org, b.Role, b.CustomRoleID); err != nil || denied {
			return denied, err
		}
	}
	return false, nil
}
