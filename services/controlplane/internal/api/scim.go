// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/scim"
)

// SCIM provisioning (ADR-0103): a token per identity provider; the SCIM
// endpoints themselves are package scim's.

func (s *Server) scimBaseURL(provider uuid.UUID) string {
	return s.sso().PublicURL() + scim.Base + "/" + provider.String()
}

// scimProvider checks the caller may see (write: change) the providers of
// org and that provider is one of them.
func (s *Server) scimProvider(ctx context.Context, org, provider uuid.UUID, write bool) (found, allowed bool, err error) {
	visible, allowed, err := s.providersCaller(ctx, org, write)
	if err != nil || !visible {
		return false, false, err
	}
	if _, err := s.sso().Get(ctx, org, provider); errors.Is(err, iam.ErrNotFound) {
		return false, false, nil
	} else if err != nil {
		return false, false, err
	}
	return true, allowed, nil
}

// GetIdentityProviderSCIM implements GET /orgs/{orgId}/identity-providers/{providerId}/scim.
func (s *Server) GetIdentityProviderSCIM(ctx context.Context, req apigen.GetIdentityProviderSCIMRequestObject) (apigen.GetIdentityProviderSCIMResponseObject, error) {
	found, allowed, err := s.scimProvider(ctx, req.OrgId, req.ProviderId, false)
	switch {
	case err != nil:
		return nil, err
	case !found:
		return apigen.GetIdentityProviderSCIM404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.GetIdentityProviderSCIM403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.scim().Token(ctx, req.OrgId, req.ProviderId)
	if err != nil {
		return nil, err
	}
	return apigen.GetIdentityProviderSCIM200JSONResponse{Enabled: st.Enabled, BaseUrl: s.scimBaseURL(req.ProviderId),
		CreatedAt: st.CreatedAt, LastUsedAt: st.LastUsedAt}, nil
}

// IssueIdentityProviderSCIMToken implements POST /orgs/{orgId}/identity-providers/{providerId}/scim.
func (s *Server) IssueIdentityProviderSCIMToken(ctx context.Context, req apigen.IssueIdentityProviderSCIMTokenRequestObject) (apigen.IssueIdentityProviderSCIMTokenResponseObject, error) {
	found, allowed, err := s.scimProvider(ctx, req.OrgId, req.ProviderId, true)
	switch {
	case err != nil:
		return nil, err
	case !found:
		return apigen.IssueIdentityProviderSCIMToken404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.IssueIdentityProviderSCIMToken403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	p, _ := PrincipalFrom(ctx)
	token, err := s.scim().IssueToken(ctx, req.OrgId, req.ProviderId, p.User)
	if errors.Is(err, scim.ErrNotFound) {
		return apigen.IssueIdentityProviderSCIMToken404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	if err != nil {
		return nil, err
	}
	return apigen.IssueIdentityProviderSCIMToken201JSONResponse{
		Body:    apigen.IdentityProviderSCIMToken{Token: token, BaseUrl: s.scimBaseURL(req.ProviderId)},
		Headers: apigen.IssueIdentityProviderSCIMToken201ResponseHeaders{CacheControl: &noStore},
	}, nil
}

// RevokeIdentityProviderSCIMToken implements DELETE /orgs/{orgId}/identity-providers/{providerId}/scim.
func (s *Server) RevokeIdentityProviderSCIMToken(ctx context.Context, req apigen.RevokeIdentityProviderSCIMTokenRequestObject) (apigen.RevokeIdentityProviderSCIMTokenResponseObject, error) {
	found, allowed, err := s.scimProvider(ctx, req.OrgId, req.ProviderId, true)
	nf := apigen.RevokeIdentityProviderSCIMToken404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	switch {
	case err != nil:
		return nil, err
	case !found:
		return nf, nil
	case !allowed:
		return apigen.RevokeIdentityProviderSCIMToken403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if err := s.scim().RevokeToken(ctx, req.OrgId, req.ProviderId); errors.Is(err, scim.ErrNotFound) {
		return nf, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.RevokeIdentityProviderSCIMToken204Response{}, nil
}
