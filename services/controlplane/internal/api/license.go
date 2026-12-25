// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/licensing"
)

// The installation's license (EP-LIC-02, ADR-0013). It only entitles
// premium modules: no handler here can refuse a core feature.

// GetLicense implements GET /system/license.
func (s *Server) GetLicense(ctx context.Context, _ apigen.GetLicenseRequestObject) (apigen.GetLicenseResponseObject, error) {
	c, err := s.licenseCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallLicenseRead) {
		return apigen.GetLicense403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.License.State(ctx)
	if err != nil {
		return nil, err
	}
	return apigen.GetLicense200JSONResponse(s.toAPILicense(st)), nil
}

// ImportLicense implements PUT /system/license.
func (s *Server) ImportLicense(ctx context.Context, req apigen.ImportLicenseRequestObject) (apigen.ImportLicenseResponseObject, error) {
	c, err := s.licenseCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallLicenseWrite) {
		return apigen.ImportLicense403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	var registry []byte
	if req.Body.Registry != nil {
		registry = []byte(*req.Body.Registry)
	}
	st, err := s.License.Import(ctx, c.user.ID, []byte(req.Body.License), registry)
	var refused *licensing.RefusedError
	if errors.As(err, &refused) {
		p := newProblem(http.StatusUnprocessableEntity, "LICENSE_REFUSED", "License refused", refusalDetail[refused.Reason])
		return apigen.ImportLicense422ApplicationProblemPlusJSONResponse{
			Type: p.Type, Title: p.Title, Status: p.Status, Code: p.Code, Detail: p.Detail, Instance: p.Instance,
			Reason: apigen.LicenseRefusalReason(refused.Reason),
		}, nil
	}
	if err != nil {
		return nil, err
	}
	if s.LicenseImported != nil {
		s.LicenseImported()
	}
	return apigen.ImportLicense200JSONResponse(s.toAPILicense(st)), nil
}

// RemoveLicense implements DELETE /system/license.
func (s *Server) RemoveLicense(ctx context.Context, _ apigen.RemoveLicenseRequestObject) (apigen.RemoveLicenseResponseObject, error) {
	c, err := s.licenseCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallLicenseWrite) {
		return apigen.RemoveLicense403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.License.Remove(ctx)
	if errors.Is(err, licensing.ErrNoLicense) {
		return apigen.RemoveLicense404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	}
	if err != nil {
		return nil, err
	}
	return apigen.RemoveLicense200JSONResponse(s.toAPILicense(st)), nil
}

func (s *Server) licenseCaller(ctx context.Context) (caller, error) {
	if s.License == nil {
		return caller{}, errors.New("license store not configured")
	}
	return s.installationCaller(ctx)
}

var refusalDetail = map[string]string{
	licensing.ReasonMalformed:       "The license is not a BastionOS license file.",
	licensing.ReasonBadSignature:    "The signature does not verify: the file was changed.",
	licensing.ReasonUntrustedRoot:   "The trust registry is not signed by a root this release trusts.",
	licensing.ReasonRollback:        "The trust registry is older than one already accepted.",
	licensing.ReasonUnknownKey:      "The license is signed by a key the trust registry does not list, or has revoked.",
	licensing.ReasonKeyWindow:       "The license was issued outside its signing key's validity.",
	licensing.ReasonRevoked:         "The license is revoked.",
	licensing.ReasonInvalidPayload:  "The license's content is not valid.",
	licensing.ReasonExpired:         "The license has expired, grace period included.",
	licensing.ReasonInstance:        "The license is bound to another installation.",
	licensing.ReasonNoRegistry:      "No trust registry is stored: import one with the license.",
	licensing.ReasonInvalidRegistry: "The trust registry is not valid.",
	licensing.ReasonIssuedInFuture:  "The license was issued after this server's time: check the clock.",
	licensing.ReasonExtension:       "The grace extension is not for the stored license.",
	licensing.ReasonReplaced:        "A newer license imported here replaces this one.",
}

func apiFeatures(fs []license.Feature) []apigen.EditionFeature {
	out := make([]apigen.EditionFeature, 0, len(fs))
	for _, f := range fs {
		out = append(out, apigen.EditionFeature(f))
	}
	return out
}

func (s *Server) toAPILicense(st licensing.State) apigen.LicenseState {
	var ceiling *int
	if st.Assets.Ceiling > 0 {
		c := st.Assets.Ceiling
		ceiling = &c
	}
	out := apigen.LicenseState{
		InstallationId: st.InstallationID,
		Status:         apigen.LicenseStateStatus(st.Status),
		Edition:        apigen.LicenseStateEdition(st.Edition),
		Tier:           apigen.EditionTier(st.Tier),
		Features:       apiFeatures(st.Features),
		ClockBehind:    st.ClockBehind,
		Assets: apigen.LicenseAssets{
			Max: st.Assets.Max, Used: st.Assets.Used,
			OverageSince: st.Assets.OverageSince, RefusedFrom: st.Assets.RefusedFrom, Ceiling: ceiling,
		},
		RegistryVersion: int64(min(st.RegistryVersion, 1<<62)), //nolint:gosec // bounded above
		ImportedAt:      st.ImportedAt,
		ImportedBy:      st.ImportedBy,
		Modules:         append([]string{}, st.Modules...),
		Seats: apigen.LicenseSeats{
			Entitled: st.Seats.Entitled, Used: st.Seats.Used,
			OverageSince: st.Seats.OverageSince, LimitedFrom: st.Seats.LimitedFrom,
		},
	}
	if st.Reason != "" {
		out.Reason = &st.Reason
	}
	if st.Limited != "" {
		l := apigen.LicenseStateLimited(st.Limited)
		out.Limited = &l
	}
	if c := st.Contact; c.Mode != license.ConnectionUnset {
		out.Contact = &apigen.LicenseContact{Mode: apigen.LicenseContactMode(c.Mode), LastAt: c.LastAt, ClosesAt: c.ClosesAt,
			ExtendedUntil: c.ExtendedUntil, ReplacedAt: c.ReplacedAt, Overdue: c.Overdue,
			ReportingOff: c.Mode == license.ConnectionConnected && s.DailyContactOff}
	}
	if l := st.License; l != nil {
		d := apigen.LicenseDetails{
			LicenseId: l.LicenseID, CustomerId: l.CustomerID, Edition: string(l.Edition), Kid: l.Kid,
			Tier: apigen.EditionTier(l.Tier), MaxAssets: l.MaxAssets, Features: apiFeatures(l.Features),
			Modules: append([]string{}, l.Modules...), TotalPrivilegedUsers: l.TotalPrivilegedUsers,
			NotBefore: l.NotBefore, NotAfter: l.NotAfter, GraceUntil: l.GraceUntil,
		}
		if l.InstanceBinding != "" {
			d.InstanceBinding = &l.InstanceBinding
		}
		out.License = &d
	}
	return out
}
