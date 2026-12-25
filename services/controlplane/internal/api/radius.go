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
	"github.com/su2626/bastionos/services/controlplane/internal/radius"
)

// The RADIUS second factor (ADR-0102): installation-wide settings, chosen
// by the installation's administrators.

func (s *Server) radiusCaller(ctx context.Context, perm authz.Permission) (caller, bool, error) {
	if s.RADIUS == nil {
		return caller{}, false, errors.New("radius not configured")
	}
	c, err := s.installationCaller(ctx)
	if err != nil {
		return caller{}, false, err
	}
	return c, c.installer.Has(perm), nil
}

func (s *Server) toAPIRadius(ctx context.Context, st radius.Settings) (apigen.RadiusSettings, error) {
	active, err := s.RADIUS.Active(ctx)
	if err != nil {
		return apigen.RadiusSettings{}, err
	}
	out := apigen.RadiusSettings{Enabled: st.Enabled, Active: active, Servers: st.Servers, HasSecret: st.HasSecret,
		NasIdentifier: st.NASIdentifier, TimeoutSeconds: st.TimeoutSeconds, UserAttribute: apigen.RadiusUserAttribute(st.UserAttribute),
		UpdatedAt: st.UpdatedAt}
	if st.UpdatedByName != "" {
		out.UpdatedBy = &st.UpdatedByName
	}
	return out, nil
}

const radiusSecretAgain = "Another server needs the shared secret again."

const radiusInvalid = "Invalid settings: at most 3 servers, host or host:port, without repeats; a shared secret of 16 to 128 characters; " +
	"a NAS-Identifier of 1 to 64 characters; a timeout of 1 to 30 seconds. Turning on needs a server and a shared secret."

// GetRadiusSettings implements GET /installation/radius.
func (s *Server) GetRadiusSettings(ctx context.Context, _ apigen.GetRadiusSettingsRequestObject) (apigen.GetRadiusSettingsResponseObject, error) {
	_, ok, err := s.radiusCaller(ctx, authz.InstallUsersRead)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.GetRadiusSettings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	st, err := s.RADIUS.Settings(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.toAPIRadius(ctx, st)
	if err != nil {
		return nil, err
	}
	return apigen.GetRadiusSettings200JSONResponse(out), nil
}

// SetRadiusSettings implements PUT /installation/radius.
func (s *Server) SetRadiusSettings(ctx context.Context, req apigen.SetRadiusSettingsRequestObject) (apigen.SetRadiusSettingsResponseObject, error) {
	c, ok, err := s.radiusCaller(ctx, authz.InstallUsersWrite)
	if err != nil {
		return nil, err
	}
	if !ok {
		return apigen.SetRadiusSettings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	b := req.Body
	u := radius.Update{Enabled: b.Enabled, Servers: b.Servers, Secret: b.Secret,
		NASIdentifier: b.NasIdentifier, TimeoutSeconds: b.TimeoutSeconds, UserAttribute: string(b.UserAttribute)}
	// While the license does not open RADIUS, it can only be turned off:
	// the settings are read-only, and the second factor stays asked until
	// an administrator turns it off (a license that ends never lets a
	// password alone in).
	closed, err := s.featureClosed(ctx, license.FeatureRADIUS)
	if err != nil {
		return nil, err
	}
	if closed != nil {
		if b.Enabled {
			return apigen.SetRadiusSettings403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: apigen.ForbiddenApplicationProblemPlusJSONResponse(*closed)}, nil
		}
		prev, err := s.RADIUS.Settings(ctx)
		if err != nil {
			return nil, err
		}
		u = radius.Update{Servers: prev.Servers, NASIdentifier: prev.NASIdentifier, TimeoutSeconds: prev.TimeoutSeconds, UserAttribute: prev.UserAttribute}
	}
	st, err := s.RADIUS.Set(ctx, u, c.user)
	switch {
	case errors.Is(err, radius.ErrInvalidSettings):
		return apigen.SetRadiusSettings400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(radiusInvalid)}, nil
	case errors.Is(err, radius.ErrSecretRequired):
		return apigen.SetRadiusSettings400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest(radiusSecretAgain)}, nil
	case errors.Is(err, radius.ErrUnavailable):
		s.Log.Warn("radius secret cannot be sealed", "error", err.Error())
		return apigen.SetRadiusSettings503ApplicationProblemPlusJSONResponse{UnavailableApplicationProblemPlusJSONResponse: apigen.UnavailableApplicationProblemPlusJSONResponse(
			newProblem(http.StatusServiceUnavailable, "UNAVAILABLE", "Secret cannot be sealed",
				"The shared secret is sealed like the second factors (BASTION_MFA_SEAL): that sealer is not configured or did not answer."))}, nil
	case err != nil:
		return nil, err
	}
	out, err := s.toAPIRadius(ctx, st)
	if err != nil {
		return nil, err
	}
	return apigen.SetRadiusSettings200JSONResponse(out), nil
}
