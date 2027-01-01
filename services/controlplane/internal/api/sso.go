// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/sso"
)

// Single sign-on through OpenID Connect identity providers (EP-IAM-03,
// ADR-0031): the browser flow (start, callback) and the administration of
// an organization's providers.

// ssoCookie binds a login to the browser that started it. SameSite=Lax:
// the provider sends the browser back with a top-level GET, which Lax
// cookies accompany and Strict ones do not.
const ssoCookie = "__Host-bastionos_sso"

func bindingCookie(value string) string {
	c := &http.Cookie{Name: ssoCookie, Value: value, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode}
	if value == "" {
		c.MaxAge = -1
	} else {
		c.MaxAge = int((10 * time.Minute).Seconds())
	}
	return c.String()
}

// refusalCode is what the login page is told of a refused login: why
// BastionOS does not let in someone the provider did sign in, and nothing of
// a login that went wrong before that.
func refusalCode(reason string) string {
	switch reason {
	case sso.RefusedUsername:
		return "SSO_USERNAME_INVALID"
	case sso.RefusedUsernameTaken:
		return "SSO_USERNAME_TAKEN"
	case sso.RefusedNotProvisioned, sso.RefusedNotMember:
		return "SSO_NOT_PROVISIONED"
	case sso.RefusedUserDisabled:
		return "SSO_USER_DISABLED"
	}
	return "SSO_FAILED"
}

// loginError is where a failed single sign-on sends the browser.
func loginError(code string) *string {
	u := "/login?sso_error=" + url.QueryEscape(code)
	return &u
}

// ListLoginProviders implements GET /auth/sso/providers.
func (s *Server) ListLoginProviders(ctx context.Context, _ apigen.ListLoginProvidersRequestObject) (apigen.ListLoginProvidersResponseObject, error) {
	out := apigen.LoginProviderList{Items: []struct {
		Id   apigen.UUID `json:"id"`
		Name string      `json:"name"`
	}{}}
	if s.SSO == nil {
		return apigen.ListLoginProviders200JSONResponse(out), nil
	}
	// No provider button while the license does not open single sign-on.
	if code, err := s.ssoClosed(ctx); err != nil {
		return nil, err
	} else if code != "" {
		return apigen.ListLoginProviders200JSONResponse(out), nil
	}
	var ps []sso.LoginProvider
	var err error
	if rs, through := relayFrom(ctx); through {
		// Through a relay (ADR-0043), the providers of its organization
		// opened through relays only.
		ps, err = s.SSO.RelayLoginProviders(ctx, rs.Org, rs.ID)
	} else {
		ps, err = s.SSO.LoginProviders(ctx)
	}
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		out.Items = append(out.Items, struct {
			Id   apigen.UUID `json:"id"`
			Name string      `json:"name"`
		}{Id: p.ID, Name: p.Name})
	}
	return apigen.ListLoginProviders200JSONResponse(out), nil
}

// StartSingleSignOn implements GET /auth/sso/{providerId}/start.
func (s *Server) StartSingleSignOn(ctx context.Context, req apigen.StartSingleSignOnRequestObject) (apigen.StartSingleSignOnResponseObject, error) {
	back := func(code string) (apigen.StartSingleSignOnResponseObject, error) {
		return apigen.StartSingleSignOn302Response{Headers: apigen.StartSingleSignOn302ResponseHeaders{
			Location: loginError(code), CacheControl: &noStore}}, nil
	}
	if s.SSO == nil || s.Auth == nil {
		return back("SSO_UNAVAILABLE")
	}
	if code, err := s.ssoClosed(ctx); code != "" || err != nil {
		if err != nil {
			return nil, err
		}
		return back(code)
	}
	attempt, ok := s.Auth.Attempt(clientFrom(ctx))
	if !ok {
		return back("RATE_LIMITED")
	}
	started, err := s.SSO.Start(ctx, req.ProviderId, deref(req.Params.ReturnTo), ssoRelay(ctx))
	var r *sso.Refusal
	switch {
	case errors.Is(err, sso.ErrUnavailable):
		return back("SSO_UNAVAILABLE")
	case errors.Is(err, sso.ErrNotFound):
		return back("PROVIDER_DISABLED")
	case errors.As(err, &r) && r.Reason == sso.RefusedProviderDisabled:
		return back("PROVIDER_DISABLED")
	case errors.As(err, &r):
		return back("PROVIDER_UNAVAILABLE")
	case err != nil:
		return nil, err
	}
	s.Auth.Pending(attempt) // given back when the sign-in ends well
	set := bindingCookie(started.Binding)
	return apigen.StartSingleSignOn302Response{Headers: apigen.StartSingleSignOn302ResponseHeaders{
		Location: &started.URL, SetCookie: &set, CacheControl: &noStore}}, nil
}

// continuePage goes on to the console from a page of this origin, so the
// navigation is same-site and the SameSite=Strict session cookie is sent.
func continuePage(to string) string {
	u := html.EscapeString(to)
	return `<!doctype html><html><head><meta charset="utf-8"><meta name="referrer" content="no-referrer">` +
		`<meta http-equiv="refresh" content="0;url=` + u + `"><title>BastionOS</title></head>` +
		`<body><p><a href="` + u + `">Continue</a></p></body></html>`
}

// FinishSingleSignOn implements GET /auth/sso/callback.
func (s *Server) FinishSingleSignOn(ctx context.Context, req apigen.FinishSingleSignOnRequestObject) (apigen.FinishSingleSignOnResponseObject, error) {
	back := func(code string) (apigen.FinishSingleSignOnResponseObject, error) {
		return apigen.FinishSingleSignOn302Response{Headers: apigen.FinishSingleSignOn302ResponseHeaders{
			Location: loginError(code), CacheControl: &noStore}}, nil
	}
	if s.SSO == nil || s.Auth == nil {
		return back("SSO_UNAVAILABLE")
	}
	if code, err := s.ssoClosed(ctx); code != "" || err != nil {
		if err != nil {
			return nil, err
		}
		return back(code)
	}
	c := clientFrom(ctx)
	attempt, ok := s.Auth.Attempt(c)
	if !ok {
		return back("RATE_LIMITED")
	}
	p := req.Params
	code := deref(p.Code)
	if e := deref(p.Error); e != "" {
		// The provider refused or the user cancelled: the state is still
		// consumed, so it cannot be used again, and the refusal audited.
		code = ""
	}
	res, err := s.SSO.Finish(ctx, deref(p.State), code, ssoBindingFrom(ctx), ssoRelay(ctx))
	var r *sso.Refusal
	switch {
	case errors.Is(err, sso.ErrUnavailable):
		return back("SSO_UNAVAILABLE")
	case errors.As(err, &r):
		extra := map[string]any{}
		if r.Provider != uuid.Nil {
			extra["provider_id"] = r.Provider.String()
		}
		if e := deref(p.Error); e != "" && r.Reason == sso.RefusedProviderError {
			extra["provider_error"] = truncate(e, 64)
		}
		if err := s.Auth.Refused(ctx, r.RefusalMethod(), r.Reason, r.User, "", extra, c); !errors.Is(err, auth.ErrInvalidCredentials) {
			return nil, err
		}
		return back(refusalCode(r.Reason))
	case err != nil:
		return nil, err
	}
	cookie, sess, err := s.Auth.OpenExternal(ctx, res.User, res.Provider.Protocol, res.Provider.MFA == sso.MFAProvider, res.Audit, c)
	switch {
	case errors.Is(err, auth.ErrInvalidCredentials):
		return back("SSO_FAILED")
	case err != nil:
		return nil, err
	}
	// With its start, and for SAML the response the provider posted.
	steps := 1
	if res.Provider.Protocol == sso.ProtocolSAML {
		steps = 2
	}
	s.Auth.Succeeded(attempt, steps)
	set := sessionCookie(cookie, sess.Session.ExpiresAt)
	body := continuePage(sso.SafeReturn(res.ReturnTo))
	return apigen.FinishSingleSignOn200TexthtmlResponse{
		Body: strings.NewReader(body), ContentLength: int64(len(body)),
		Headers: apigen.FinishSingleSignOn200ResponseHeaders{SetCookie: &set, CacheControl: &noStore},
	}, nil
}

// ssoRelay is the access relay a login goes through, nil from inside.
func ssoRelay(ctx context.Context) *sso.Relay {
	if rs, ok := relayFrom(ctx); ok {
		return &sso.Relay{ID: rs.ID, Org: rs.Org}
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// providersCaller checks identity_providers:read or :write, or the
// installation permission on organizations.
func (s *Server) providersCaller(ctx context.Context, org uuid.UUID, write bool) (visible, allowed bool, err error) {
	c, err := s.caller(ctx, org)
	if err != nil {
		return false, false, err
	}
	perm, install := authz.IdentityProvidersRead, authz.InstallOrgsRead
	if write {
		perm, install = authz.IdentityProvidersWrite, authz.InstallOrgsWrite
	}
	return c.visible(), c.may(perm, install), nil
}

const providerInvalid = "Invalid identity provider: the issuer is https:// (http:// only on loopback), the scopes start with openid, " +
	"claim names are JSON names, and mfa is provider or local. SAML: metadata is required, there is no client secret, " +
	"and the provider is not offered through access relays."

// providerBadRequest is the detail of a refused provider: the metadata's
// own fault when it is not usable.
func providerBadRequest(err error) apigen.BadRequestApplicationProblemPlusJSONResponse {
	if errors.Is(err, sso.ErrInvalidMetadata) {
		return badRequest("Unusable SAML metadata: " + truncate(err.Error(), 300) + ".")
	}
	return badRequest(providerInvalid)
}

func (s *Server) toAPIProvider(p sso.Provider) apigen.IdentityProvider {
	out := apigen.IdentityProvider{
		Id: p.ID, OrgId: p.OrgID, Name: p.Name, Protocol: apigen.IdentityProviderProtocol(p.Protocol), Issuer: p.Issuer,
		ClientId: p.ClientID, HasClientSecret: p.HasClientSecret, Scopes: p.Scopes, UsernameClaim: p.UsernameClaim,
		DisplayNameClaim: p.DisplayNameClaim, EmailClaim: p.EmailClaim, GroupsClaim: p.GroupsClaim, CreateUsers: p.CreateUsers,
		Mfa: apigen.IdentityProviderMFA(p.MFA), ShowOnLogin: p.ShowOnLogin, ThroughRelays: p.ThroughRelays, Status: apigen.OrganizationStatus(p.Status),
		RedirectUri: s.sso().RedirectURI(), CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
	if p.Protocol == sso.ProtocolSAML {
		md, acs := s.sso().SAMLEntityID(p.ID), s.sso().SAMLACSURL()
		out.IdpMetadata, out.SpMetadataUrl, out.AcsUrl, out.RedirectUri = &p.IDPMetadata, &md, &acs, ""
	}
	return out
}

func providerConfig(b apigen.IdentityProviderUpdate) sso.Config {
	c := sso.Config{
		Name: b.Name, Issuer: b.Issuer, ClientID: b.ClientId, Scopes: b.Scopes, UsernameClaim: b.UsernameClaim,
		DisplayNameClaim: b.DisplayNameClaim, EmailClaim: b.EmailClaim, GroupsClaim: b.GroupsClaim, CreateUsers: b.CreateUsers,
		ShowOnLogin: b.ShowOnLogin, ThroughRelays: b.ThroughRelays, IDPMetadata: b.IdpMetadata,
	}
	if b.Mfa != nil {
		m := string(*b.Mfa)
		c.MFA = &m
	}
	if b.Status != nil {
		st := string(*b.Status)
		c.Status = &st
	}
	return c
}

// ListIdentityProviders implements GET /orgs/{orgId}/identity-providers.
func (s *Server) ListIdentityProviders(ctx context.Context, req apigen.ListIdentityProvidersRequestObject) (apigen.ListIdentityProvidersResponseObject, error) {
	visible, allowed, err := s.providersCaller(ctx, req.OrgId, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.ListIdentityProviders404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.ListIdentityProviders403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	ps, err := s.sso().List(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	out := apigen.IdentityProviderList{Items: []apigen.IdentityProvider{}}
	for _, p := range ps {
		out.Items = append(out.Items, s.toAPIProvider(p))
	}
	return apigen.ListIdentityProviders200JSONResponse(out), nil
}

// CreateIdentityProvider implements POST /orgs/{orgId}/identity-providers.
func (s *Server) CreateIdentityProvider(ctx context.Context, req apigen.CreateIdentityProviderRequestObject) (apigen.CreateIdentityProviderResponseObject, error) {
	visible, allowed, err := s.providersCaller(ctx, req.OrgId, true)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.CreateIdentityProvider404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.CreateIdentityProvider403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	c := providerConfig(apigen.IdentityProviderUpdate{
		Name: &b.Name, Issuer: b.Issuer, ClientId: b.ClientId, Scopes: b.Scopes, UsernameClaim: b.UsernameClaim,
		DisplayNameClaim: b.DisplayNameClaim, EmailClaim: b.EmailClaim, GroupsClaim: b.GroupsClaim, CreateUsers: b.CreateUsers,
		Mfa: b.Mfa, ShowOnLogin: b.ShowOnLogin, ThroughRelays: b.ThroughRelays, IdpMetadata: b.IdpMetadata,
	})
	protocol := sso.ProtocolOIDC
	if b.Protocol != nil {
		protocol = string(*b.Protocol)
	}
	c.Protocol = &protocol
	if protocol == sso.ProtocolOIDC && (b.Issuer == nil || b.ClientId == nil || b.IdpMetadata != nil) ||
		protocol == sso.ProtocolSAML && (b.Issuer != nil || b.ClientId != nil || b.IdpMetadata == nil) {
		return apigen.CreateIdentityProvider400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"OpenID Connect takes issuer and client_id; SAML takes idp_metadata instead.")}, nil
	}
	p, err := s.sso().Create(ctx, req.OrgId, c)
	switch {
	case errors.Is(err, sso.ErrUnavailable):
		return apigen.CreateIdentityProvider503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: apigen.UnavailableApplicationProblemPlusJSONResponse(
			newProblem(http.StatusServiceUnavailable, "SSO_UNAVAILABLE", "Single sign-on is off",
				"SAML needs the console's public address (BASTION_PUBLIC_URL)."))}, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.CreateIdentityProvider409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"IDENTITY_PROVIDER_NAME_TAKEN", "An identity provider already has this name")}, nil
	case errors.Is(err, iam.ErrInvalid), errors.Is(err, sso.ErrInvalidMetadata):
		return apigen.CreateIdentityProvider400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: providerBadRequest(err)}, nil
	case errors.Is(err, iam.ErrNotFound):
		return apigen.CreateIdentityProvider404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.CreateIdentityProvider201JSONResponse(s.toAPIProvider(p)), nil
}

// GetIdentityProvider implements GET /orgs/{orgId}/identity-providers/{providerId}.
func (s *Server) GetIdentityProvider(ctx context.Context, req apigen.GetIdentityProviderRequestObject) (apigen.GetIdentityProviderResponseObject, error) {
	visible, allowed, err := s.providersCaller(ctx, req.OrgId, false)
	nf := apigen.GetIdentityProvider404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.GetIdentityProvider403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, err := s.sso().Get(ctx, req.OrgId, req.ProviderId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.GetIdentityProvider200JSONResponse(s.toAPIProvider(p)), nil
}

// UpdateIdentityProvider implements PATCH /orgs/{orgId}/identity-providers/{providerId}.
func (s *Server) UpdateIdentityProvider(ctx context.Context, req apigen.UpdateIdentityProviderRequestObject) (apigen.UpdateIdentityProviderResponseObject, error) {
	visible, allowed, err := s.providersCaller(ctx, req.OrgId, true)
	nf := apigen.UpdateIdentityProvider404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.UpdateIdentityProvider403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, err := s.sso().Update(ctx, req.OrgId, req.ProviderId, providerConfig(*req.Body))
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrConflict):
		return apigen.UpdateIdentityProvider409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"IDENTITY_PROVIDER_NAME_TAKEN", "An identity provider already has this name")}, nil
	case errors.Is(err, sso.ErrIssuerInUse):
		return apigen.UpdateIdentityProvider409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"IDENTITY_PROVIDER_ISSUER_LOCKED", "Users log in with this provider: its issuer cannot change; create another provider instead")}, nil
	case errors.Is(err, iam.ErrInvalid), errors.Is(err, sso.ErrInvalidMetadata):
		return apigen.UpdateIdentityProvider400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: providerBadRequest(err)}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateIdentityProvider200JSONResponse(s.toAPIProvider(p)), nil
}

// DeleteIdentityProvider implements DELETE /orgs/{orgId}/identity-providers/{providerId}.
func (s *Server) DeleteIdentityProvider(ctx context.Context, req apigen.DeleteIdentityProviderRequestObject) (apigen.DeleteIdentityProviderResponseObject, error) {
	visible, allowed, err := s.providersCaller(ctx, req.OrgId, true)
	nf := apigen.DeleteIdentityProvider404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.DeleteIdentityProvider403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.sso().Delete(ctx, req.OrgId, req.ProviderId)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, sso.ErrInUse):
		return apigen.DeleteIdentityProvider409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"IDENTITY_PROVIDER_IN_USE", "Users log in with this provider: disable it instead")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.DeleteIdentityProvider204Response{}, nil
}

// SetIdentityProviderClientSecret implements PUT /orgs/{orgId}/identity-providers/{providerId}/client-secret.
func (s *Server) SetIdentityProviderClientSecret(ctx context.Context, req apigen.SetIdentityProviderClientSecretRequestObject) (apigen.SetIdentityProviderClientSecretResponseObject, error) {
	visible, allowed, err := s.providersCaller(ctx, req.OrgId, true)
	nf := apigen.SetIdentityProviderClientSecret404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.SetIdentityProviderClientSecret403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	err = s.sso().SetClientSecret(ctx, req.OrgId, req.ProviderId, deref(req.Body.Secret))
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case errors.Is(err, iam.ErrInvalid):
		return apigen.SetIdentityProviderClientSecret400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"The secret must be 1 to 1024 bytes of text, for an OpenID Connect provider.")}, nil
	case errors.Is(err, sso.ErrVaultUnavailable):
		s.Log.WarnContext(ctx, "storing a client secret failed", "provider", req.ProviderId.String(), "error", err)
		return apigen.SetIdentityProviderClientSecret503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: secretsUnavailable()}, nil
	case err != nil:
		return nil, err
	}
	return apigen.SetIdentityProviderClientSecret204Response{}, nil
}

// TestIdentityProvider implements POST /orgs/{orgId}/identity-providers/{providerId}/test.
func (s *Server) TestIdentityProvider(ctx context.Context, req apigen.TestIdentityProviderRequestObject) (apigen.TestIdentityProviderResponseObject, error) {
	visible, allowed, err := s.providersCaller(ctx, req.OrgId, true)
	nf := apigen.TestIdentityProvider404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.TestIdentityProvider403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	ep, err := s.sso().Test(ctx, req.OrgId, req.ProviderId)
	switch {
	case errors.Is(err, iam.ErrNotFound):
		return nf, nil
	case err != nil:
		code, msg := "DISCOVERY_FAILED", truncate(err.Error(), 300)
		return apigen.TestIdentityProvider200JSONResponse(apigen.IdentityProviderTest{Ok: false, Error: &code, Message: &msg}), nil
	}
	out := apigen.IdentityProviderTest{Ok: true, AuthorizationEndpoint: &ep.Authorization}
	if ep.Token != "" {
		out.TokenEndpoint = &ep.Token
	}
	if ep.EndSession != "" {
		out.EndSessionEndpoint = &ep.EndSession
	}
	return apigen.TestIdentityProvider200JSONResponse(out), nil
}

func toAPIMappings(ms []sso.Mapping) apigen.IdentityProviderGroupMappingList {
	out := apigen.IdentityProviderGroupMappingList{Items: []apigen.IdentityProviderGroupMapping{}}
	for _, m := range ms {
		out.Items = append(out.Items, apigen.IdentityProviderGroupMapping{Value: m.Value, GroupId: m.GroupID, GroupName: &m.GroupName})
	}
	return out
}

// ListIdentityProviderGroupMappings implements GET .../group-mappings.
func (s *Server) ListIdentityProviderGroupMappings(ctx context.Context, req apigen.ListIdentityProviderGroupMappingsRequestObject) (apigen.ListIdentityProviderGroupMappingsResponseObject, error) {
	visible, allowed, err := s.providersCaller(ctx, req.OrgId, false)
	nf := apigen.ListIdentityProviderGroupMappings404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.ListIdentityProviderGroupMappings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	ms, err := s.sso().Mappings(ctx, req.OrgId, req.ProviderId)
	if errors.Is(err, iam.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.ListIdentityProviderGroupMappings200JSONResponse(toAPIMappings(ms)), nil
}

// SetIdentityProviderGroupMappings implements PUT .../group-mappings.
func (s *Server) SetIdentityProviderGroupMappings(ctx context.Context, req apigen.SetIdentityProviderGroupMappingsRequestObject) (apigen.SetIdentityProviderGroupMappingsResponseObject, error) {
	visible, allowed, err := s.providersCaller(ctx, req.OrgId, true)
	nf := apigen.SetIdentityProviderGroupMappings404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return nf, nil
	case !allowed:
		return apigen.SetIdentityProviderGroupMappings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	ms := make([]sso.Mapping, 0, len(req.Body.Items))
	for _, m := range req.Body.Items {
		ms = append(ms, sso.Mapping{Value: m.Value, GroupID: m.GroupId})
	}
	err = s.sso().SetMappings(ctx, req.OrgId, req.ProviderId, ms)
	switch {
	case errors.Is(err, iam.ErrInvalid):
		return apigen.SetIdentityProviderGroupMappings400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(
			"Each value is 1 to 256 characters, given once, and maps to a group of the organization.")}, nil
	case errors.Is(err, iam.ErrNotFound):
		// The provider, or a group, is not there.
		return nf, nil
	case err != nil:
		return nil, err
	}
	out, err := s.sso().Mappings(ctx, req.OrgId, req.ProviderId)
	if err != nil {
		return nil, err
	}
	return apigen.SetIdentityProviderGroupMappings200JSONResponse(toAPIMappings(out)), nil
}
