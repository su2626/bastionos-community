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
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// What an API token may not do although its scope holds the permission
// (ADR-0141): the answer is the one of the operations closed to tokens.

func consoleOnly(detail string) apigen.ForbiddenApplicationProblemPlusJSONResponse {
	return apigen.ForbiddenApplicationProblemPlusJSONResponse(newProblem(http.StatusForbidden, errBrowserOnly.Code, errBrowserOnly.Title, detail))
}

const (
	ownAccessDetail = "An API token does not write an access policy that names its own user or one of their groups. " +
		"This needs a session of the console."
	replaceSecretDetail = "An API token stores the first secret only; replacing a secret needs a session of the console." // #nosec G101 -- an error message, not a credential
)

// tokenUser returns the user of the API token the request was made with.
func tokenUser(ctx context.Context) (uuid.UUID, bool) {
	s, ok := authz.TokenScopeFrom(ctx)
	return s.User, ok
}

// namesSubject reports whether a policy with these subjects applies to
// user, a member of memberOf.
func namesSubject(users, groups []uuid.UUID, user uuid.UUID, memberOf []uuid.UUID) bool {
	if slices.Contains(users, user) {
		return true
	}
	return slices.ContainsFunc(groups, func(g uuid.UUID) bool { return slices.Contains(memberOf, g) })
}

// tokenOwnAccess reports whether the request is made with an API token
// and the policy subjects name the token's user, directly or through a
// group of theirs in org: a token never changes its own user's access.
func (s *Server) tokenOwnAccess(ctx context.Context, org uuid.UUID, users, groups []uuid.UUID) (bool, error) {
	user, ok := tokenUser(ctx)
	if !ok {
		return false, nil
	}
	if slices.Contains(users, user) {
		return true, nil
	}
	if len(groups) == 0 {
		return false, nil
	}
	ms, err := s.IAM.UserGroupMemberships(ctx, org, user)
	if err != nil {
		return false, err
	}
	memberOf := make([]uuid.UUID, 0, len(ms))
	for _, m := range ms {
		memberOf = append(memberOf, m.GroupID)
	}
	return namesSubject(users, groups, user, memberOf), nil
}

// tokenOwnPolicy is tokenOwnAccess for a recorded policy: changing or
// deleting a policy that applies to the token's user (lifting a denial,
// widening a grant) changes their access too. A policy that does not
// exist is nobody's.
func (s *Server) tokenOwnPolicy(ctx context.Context, org, id uuid.UUID) (bool, error) {
	if _, ok := tokenUser(ctx); !ok {
		return false, nil
	}
	p, err := s.Access.Get(ctx, org, id)
	if errors.Is(err, iam.ErrNotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return s.tokenOwnAccess(ctx, org, p.Users, p.Groups)
}

// tokenReplacesSecret reports whether the request is made with an API
// token and a secret is already there: a token stores the first secret
// of an account or of a reusable account, and never replaces one.
func tokenReplacesSecret(ctx context.Context, hasSecret bool) bool {
	_, ok := tokenUser(ctx)
	return ok && hasSecret
}
