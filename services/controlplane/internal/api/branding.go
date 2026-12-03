// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/branding"
)

// The console in the customer's colours (ADR-0104). Branding is the
// extension point: the Community build leaves it nil, so GET answers
// BastionOS's own branding and PUT answers EDITION_REQUIRED whatever the
// license. Reads are public: the sign-in page needs them.

func toAPIBranding(b branding.Branding) apigen.Branding {
	out := apigen.Branding{Customized: b.Customized(), UpdatedAt: b.UpdatedAt}
	opt := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	out.ProductName, out.Accent, out.LoginMessage = opt(b.ProductName), opt(b.Accent), opt(b.LoginMessage)
	out.Logo, out.LogoDark, out.Favicon = opt(b.Logo), opt(b.LogoDark), opt(b.Favicon)
	if b.BannerText != "" {
		out.Banner = &struct {
			Level apigen.BannerLevel `json:"level"`
			Text  string             `json:"text"`
		}{Level: apigen.BannerLevel(b.BannerLevel), Text: b.BannerText}
	}
	return out
}

// GetBranding implements GET /branding.
func (s *Server) GetBranding(ctx context.Context, _ apigen.GetBrandingRequestObject) (apigen.GetBrandingResponseObject, error) {
	// Revalidated at every load: a change shows at the next page.
	noCache := "no-cache"
	var b branding.Branding
	if s.Branding != nil {
		var err error
		if b, err = s.Branding.Get(ctx); err != nil {
			return nil, err
		}
	}
	return apigen.GetBranding200JSONResponse{Body: toAPIBranding(b), Headers: apigen.GetBranding200ResponseHeaders{CacheControl: &noCache}}, nil
}

func (s *Server) brandingCaller(ctx context.Context) (caller, bool, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return caller{}, false, err
	}
	return c, c.installer.Has(authz.InstallBrandingWrite), nil
}

func val[T ~string](p *T) string {
	if p == nil {
		return ""
	}
	return string(*p)
}

// SetBranding implements PUT /installation/branding. The edition gate
// (x-bastionos-edition-feature: branding) has already run.
func (s *Server) SetBranding(ctx context.Context, req apigen.SetBrandingRequestObject) (apigen.SetBrandingResponseObject, error) {
	c, ok, err := s.brandingCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.SetBranding403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if s.Branding == nil {
		// The Community build: no code keeps a branding.
		return apigen.SetBranding403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(editionRequired(license.FeatureBranding))}, nil
	}
	next := branding.Branding{
		ProductName: val(req.Body.ProductName), Accent: val(req.Body.Accent), Logo: val(req.Body.Logo), LogoDark: val(req.Body.LogoDark),
		Favicon: val(req.Body.Favicon), LoginMessage: val(req.Body.LoginMessage), BannerText: val(req.Body.BannerText), BannerLevel: val(req.Body.BannerLevel),
	}
	if err := next.Normalize(); err != nil {
		var inv *branding.InvalidError
		if errors.As(err, &inv) {
			return apigen.SetBranding400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(inv.Field + ": " + inv.Reason + ".")}, nil
		}
		return nil, err
	}
	b, err := s.Branding.Set(ctx, next, audit.UserActor(c.user.ID, c.user.Username))
	if err != nil {
		return nil, err
	}
	s.Log.Info("branding changed", "by", c.user.ID, "customized", b.Customized())
	return apigen.SetBranding200JSONResponse(toAPIBranding(b)), nil
}

// ResetBranding implements DELETE /installation/branding: allowed whatever
// the license, as disabling is (ADR-0098 §2).
func (s *Server) ResetBranding(ctx context.Context, _ apigen.ResetBrandingRequestObject) (apigen.ResetBrandingResponseObject, error) {
	c, ok, err := s.brandingCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.ResetBranding403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	if s.Branding == nil {
		return apigen.ResetBranding200JSONResponse(toAPIBranding(branding.Branding{})), nil
	}
	b, err := s.Branding.Reset(ctx, audit.UserActor(c.user.ID, c.user.Username))
	if err != nil {
		return nil, err
	}
	s.Log.Info("branding reset", "by", c.user.ID)
	return apigen.ResetBranding200JSONResponse(toAPIBranding(b)), nil
}
