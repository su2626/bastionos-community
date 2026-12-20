// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/apitoken"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/signin"
)

// API tokens (EP-IAM-07, ADR-0141).

// browserOnly reports whether the operation is closed to API tokens: the
// second-factor steps and the operations marked x-bastionos-browser-only,
// which belong to a browser session (tickets bound to it, ceremonies,
// tokens themselves).
func browserOnly(op *openapi3.Operation) bool {
	v, _ := op.Extensions["x-bastionos-browser-only"].(bool)
	return v || mfaStep(op) || keyStep(op) || approvalStep(op)
}

var errBrowserOnly = newProblem(http.StatusForbidden, "BROWSER_SESSION_REQUIRED", "Not open to API tokens",
	"This operation needs a session of the console.")

// bearer returns the token of an Authorization: Bearer header.
func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !equalFoldASCII(h[:7], "bearer ") {
		return "", false
	}
	return h[7:], true
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// PortalOnlyChecker is what API tokens need of the session service
// (auth.Service): whether a user works through a portal only.
type PortalOnlyChecker interface {
	PortalOnly(ctx context.Context, user uuid.UUID) (bool, error)
}

// authenticateToken authenticates a request made with an API token. It
// reports whether the request may continue; otherwise it has written the
// problem.
func (s *Server) authenticateToken(w http.ResponseWriter, r *http.Request, secret string, op *openapi3.Operation) (*http.Request, bool) {
	ctx := r.Context()
	if _, through := relayFrom(ctx); through || s.APITokens == nil {
		// A relay serves the console of its users only (ADR-0043).
		WriteProblem(w, newProblem(http.StatusUnauthorized, "UNAUTHENTICATED", "Not authenticated", ""))
		return r, false
	}
	t, user, err := s.APITokens.Authenticate(ctx, secret, clientFrom(ctx).Address)
	switch {
	case errors.Is(err, apitoken.ErrUnauthenticated):
		WriteProblem(w, newProblem(http.StatusUnauthorized, "UNAUTHENTICATED", "Not authenticated", "The API token is unknown, expired or revoked."))
		return r, false
	case err != nil:
		s.Log.Error("API token lookup failed", "error", err.Error())
		WriteProblem(w, newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Temporarily unavailable", ""))
		return r, false
	}
	// An external member who has a portal works through it only, and a
	// portal serves no API token (ADR-0043, amended 2026-12-19): their
	// tokens are refused.
	if po, ok := s.Auth.(PortalOnlyChecker); ok {
		only, err := po.PortalOnly(ctx, user.ID)
		if err != nil {
			s.Log.Error("API token lookup failed", "error", err.Error())
			WriteProblem(w, newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Temporarily unavailable", ""))
			return r, false
		}
		if only {
			WriteProblem(w, newProblem(http.StatusUnauthorized, "UNAUTHENTICATED", "Not authenticated", "The API token is unknown, expired or revoked."))
			return r, false
		}
	}
	// The sign-in rules (ADR-0137) hold for every call made with a token,
	// as for a sign-in of the console: a rule that denies, or that would
	// ask a reviewer, refuses the call.
	if s.SignIn != nil {
		ip, err := netip.ParseAddr(clientFrom(ctx).Address)
		if err != nil {
			ip = netip.Addr{}
		}
		d, err := s.SignIn.Decide(ctx, user.ID, signin.ClientConsole, ip)
		if err != nil {
			s.Log.Error("sign-in rules failed", "error", err.Error())
			WriteProblem(w, newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Temporarily unavailable", ""))
			return r, false
		}
		if d.Action != signin.ActionAllow {
			WriteProblem(w, newProblem(http.StatusForbidden, "SIGN_IN_RULE", "Refused by a sign-in rule",
				"A sign-in rule refuses this user from this network or at this hour."))
			return r, false
		}
	}
	p := auth.Principal{User: user, MFA: auth.MFAComplete, Token: &auth.TokenRef{ID: t.ID, Name: t.Name, Prefix: t.Prefix}}
	ctx = context.WithValue(ctx, principalKey, p)
	ctx = authz.WithTokenScope(ctx, t.Scope())
	// The trail names the token beside its user.
	ctx = audit.WithActor(ctx, audit.Actor{Type: audit.ActorUser, ID: user.ID.String(),
		Display: user.Username + " (API token " + apitoken.Prefix + t.Prefix + ")"})
	r = r.WithContext(ctx)
	if browserOnly(op) {
		WriteProblem(w, errBrowserOnly)
		return r, false
	}
	return r, true
}

func toAPIToken(t apitoken.Token, now time.Time) apigen.ApiToken {
	out := apigen.ApiToken{
		Id: t.ID, UserId: t.UserID, Username: t.Username, Name: t.Name, Prefix: t.Prefix, Preset: t.Preset,
		Permissions: authz.PermStrings(t.Permissions), CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt,
		LastUsedAt: t.LastUsedAt, RevokedAt: t.RevokedAt, Status: apigen.ApiTokenStatus("active"),
	}
	if t.OrgID != uuid.Nil {
		id := t.OrgID
		out.OrgId = &id
	}
	if t.LastUsedAddress != "" {
		a := t.LastUsedAddress
		out.LastUsedAddress = &a
	}
	switch {
	case t.RevokedAt != nil:
		out.Status = "revoked"
	case !t.ExpiresAt.After(now):
		out.Status = "expired"
	}
	return out
}

func (s *Server) apiTokens() (*apitoken.Service, error) {
	if s.APITokens == nil {
		return nil, errors.New("API tokens not configured")
	}
	return s.APITokens, nil
}

// ListApiTokenPresets implements GET /api-token-presets.
func (s *Server) ListApiTokenPresets(context.Context, apigen.ListApiTokenPresetsRequestObject) (apigen.ListApiTokenPresetsResponseObject, error) {
	out := apigen.ListApiTokenPresets200JSONResponse{Permissions: authz.PermStrings(authz.AllPermissions())}
	for _, p := range authz.TokenPresets() {
		out.Presets = append(out.Presets, apigen.ApiTokenPreset{Name: p.Name, Permissions: authz.PermStrings(p.Permissions)})
	}
	return out, nil
}

// ListMyApiTokens implements GET /me/api-tokens.
func (s *Server) ListMyApiTokens(ctx context.Context, _ apigen.ListMyApiTokensRequestObject) (apigen.ListMyApiTokensResponseObject, error) {
	svc, err := s.apiTokens()
	if err != nil {
		return nil, err
	}
	p, _ := PrincipalFrom(ctx)
	list, err := svc.List(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	out := apigen.ListMyApiTokens200JSONResponse{Items: make([]apigen.ApiToken, len(list))}
	now := time.Now()
	for i, t := range list {
		out.Items[i] = toAPIToken(t, now)
	}
	return out, nil
}

// CreateMyApiToken implements POST /me/api-tokens.
func (s *Server) CreateMyApiToken(ctx context.Context, req apigen.CreateMyApiTokenRequestObject) (apigen.CreateMyApiTokenResponseObject, error) {
	svc, err := s.apiTokens()
	if err != nil {
		return nil, err
	}
	p, _ := PrincipalFrom(ctx)
	c := apitoken.Create{Name: req.Body.Name, Preset: req.Body.Preset, ExpiresAt: req.Body.ExpiresAt, Address: clientFrom(ctx).Address}
	if req.Body.Permissions != nil {
		for _, perm := range *req.Body.Permissions {
			c.Permissions = append(c.Permissions, authz.Permission(perm))
		}
	}
	if req.Body.OrgId != nil {
		c.OrgID = *req.Body.OrgId
	}
	t, secret, err := svc.Create(ctx, p.User, c)
	switch {
	case errors.Is(err, apitoken.ErrInvalid):
		return apigen.CreateMyApiToken400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"Give a name (1 to 64 characters), a known scope with its permissions, an organization you belong to and an expiry between one hour and 366 days.")}, nil
	case errors.Is(err, apitoken.ErrTooMany):
		return apigen.CreateMyApiToken409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"TOO_MANY_TOKENS", "At most 50 active API tokens per user")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateMyApiToken201JSONResponse{Body: apigen.ApiTokenCreated{Token: toAPIToken(t, time.Now()), Secret: secret},
		Headers: apigen.CreateMyApiToken201ResponseHeaders{CacheControl: &noStore}}, nil
}

// RevokeMyApiToken implements DELETE /me/api-tokens/{tokenId}.
func (s *Server) RevokeMyApiToken(ctx context.Context, req apigen.RevokeMyApiTokenRequestObject) (apigen.RevokeMyApiTokenResponseObject, error) {
	svc, err := s.apiTokens()
	if err != nil {
		return nil, err
	}
	p, _ := PrincipalFrom(ctx)
	_, err = svc.Revoke(ctx, req.TokenId, p.User.ID, p.User.ID)
	if errors.Is(err, apitoken.ErrNotFound) {
		return apigen.RevokeMyApiToken404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.RevokeMyApiToken204Response{}, nil
}

// ListApiTokens implements GET /api-tokens.
func (s *Server) ListApiTokens(ctx context.Context, _ apigen.ListApiTokensRequestObject) (apigen.ListApiTokensResponseObject, error) {
	svc, err := s.apiTokens()
	if err != nil {
		return nil, err
	}
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallUsersRead) {
		return apigen.ListApiTokens403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	list, err := svc.List(ctx, uuid.Nil)
	if err != nil {
		return nil, err
	}
	out := apigen.ListApiTokens200JSONResponse{Items: make([]apigen.ApiToken, len(list))}
	now := time.Now()
	for i, t := range list {
		out.Items[i] = toAPIToken(t, now)
	}
	return out, nil
}

// RevokeApiToken implements DELETE /api-tokens/{tokenId}.
func (s *Server) RevokeApiToken(ctx context.Context, req apigen.RevokeApiTokenRequestObject) (apigen.RevokeApiTokenResponseObject, error) {
	svc, err := s.apiTokens()
	if err != nil {
		return nil, err
	}
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallUsersWrite) {
		return apigen.RevokeApiToken403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	_, err = svc.Revoke(ctx, req.TokenId, uuid.Nil, c.user.ID)
	if errors.Is(err, apitoken.ErrNotFound) {
		return apigen.RevokeApiToken404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.RevokeApiToken204Response{}, nil
}

// tokenOrgs keeps, of the organizations ids, the one an API token of the
// request is limited to, if any.
func tokenOrgs(ctx context.Context, ids []uuid.UUID) []uuid.UUID {
	ts, ok := authz.TokenScopeFrom(ctx)
	if !ok || ts.Org == uuid.Nil {
		return ids
	}
	if slices.Contains(ids, ts.Org) {
		return []uuid.UUID{ts.Org}
	}
	return []uuid.UUID{}
}
