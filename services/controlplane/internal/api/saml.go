// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/auth"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/sso"
)

// Single sign-on with SAML 2.0 (EP-IAM-09, ADR-0058): BastionOS' service
// provider metadata, and the assertion consumer service. The login starts
// and finishes like an OpenID Connect one (StartSingleSignOn,
// FinishSingleSignOn).

// GetSamlServiceProviderMetadata implements GET /auth/sso/saml/{providerId}/metadata.
func (s *Server) GetSamlServiceProviderMetadata(ctx context.Context, req apigen.GetSamlServiceProviderMetadataRequestObject) (apigen.GetSamlServiceProviderMetadataResponseObject, error) {
	nf := apigen.GetSamlServiceProviderMetadata404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}
	if s.SSO == nil {
		return nf, nil
	}
	b, err := s.SSO.SPMetadata(ctx, req.ProviderId)
	switch {
	case errors.Is(err, sso.ErrUnavailable), errors.Is(err, iam.ErrNotFound), errors.Is(err, sso.ErrInvalidMetadata):
		return nf, nil
	case err != nil:
		return nil, err
	}
	return apigen.GetSamlServiceProviderMetadata200ApplicationsamlmetadataXmlResponse{
		Body: bytes.NewReader(b), ContentLength: int64(len(b)),
		Headers: apigen.GetSamlServiceProviderMetadata200ResponseHeaders{CacheControl: &noStore},
	}, nil
}

// SamlAssertionConsumer implements POST /auth/sso/saml/acs: the response
// is parked on its login, and the browser goes on to the callback, where
// its binding cookie comes back and the response is verified.
func (s *Server) SamlAssertionConsumer(ctx context.Context, req apigen.SamlAssertionConsumerRequestObject) (apigen.SamlAssertionConsumerResponseObject, error) {
	back := func(code string) (apigen.SamlAssertionConsumerResponseObject, error) {
		return apigen.SamlAssertionConsumer302Response{Headers: apigen.SamlAssertionConsumer302ResponseHeaders{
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
	state := deref(req.Body.RelayState)
	err := s.SSO.ParkSAMLResponse(ctx, state, req.Body.SAMLResponse)
	var r *sso.Refusal
	switch {
	case errors.Is(err, sso.ErrUnavailable):
		return back("SSO_UNAVAILABLE")
	case errors.As(err, &r):
		extra := map[string]any{}
		if r.Provider != uuid.Nil {
			extra["provider_id"] = r.Provider.String()
		}
		if err := s.Auth.Refused(ctx, r.RefusalMethod(), r.Reason, r.User, "", extra, c); !errors.Is(err, auth.ErrInvalidCredentials) {
			return nil, err
		}
		return back("SSO_FAILED")
	case err != nil:
		return nil, err
	}
	s.Auth.Pending(attempt) // given back when the sign-in ends well
	body := continuePage("/api/v1/auth/sso/callback?state=" + url.QueryEscape(state))
	return apigen.SamlAssertionConsumer200TexthtmlResponse{
		Body: strings.NewReader(body), ContentLength: int64(len(body)),
		Headers: apigen.SamlAssertionConsumer200ResponseHeaders{CacheControl: &noStore},
	}, nil
}
