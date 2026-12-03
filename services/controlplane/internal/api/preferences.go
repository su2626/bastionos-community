// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

func toAPIPreferences(p iam.Preferences) apigen.Preferences {
	return apigen.Preferences{
		UiTheme: apigen.UITheme(p.UITheme), TerminalTheme: apigen.TerminalTheme(p.TerminalTheme), Locale: apigen.Locale(p.Locale),
		TerminalSuggestions: p.TerminalSuggestions,
	}
}

func asString[T ~string](v *T) *string {
	if v == nil {
		return nil
	}
	s := string(*v)
	return &s
}

// GetMyPreferences implements GET /me/preferences.
func (s *Server) GetMyPreferences(ctx context.Context, _ apigen.GetMyPreferencesRequestObject) (apigen.GetMyPreferencesResponseObject, error) {
	p, ok := PrincipalFrom(ctx)
	if !ok || s.Directory == nil {
		return nil, errors.New("session without principal")
	}
	prefs, err := s.Directory.GetPreferences(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	return apigen.GetMyPreferences200JSONResponse(toAPIPreferences(prefs)), nil
}

// UpdateMyPreferences implements PATCH /me/preferences.
func (s *Server) UpdateMyPreferences(ctx context.Context, req apigen.UpdateMyPreferencesRequestObject) (apigen.UpdateMyPreferencesResponseObject, error) {
	p, ok := PrincipalFrom(ctx)
	if !ok || s.IAM == nil {
		return nil, errors.New("session without principal")
	}
	prefs, err := s.IAM.UpdatePreferences(ctx, p.User.ID, iam.PreferencesUpdate{
		UITheme: asString(req.Body.UiTheme), TerminalTheme: asString(req.Body.TerminalTheme), Locale: asString(req.Body.Locale),
		TerminalSuggestions: req.Body.TerminalSuggestions,
	})
	switch {
	case errors.Is(err, iam.ErrInvalid):
		return apigen.UpdateMyPreferences400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: badRequest("Unknown value.")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.UpdateMyPreferences200JSONResponse(toAPIPreferences(prefs)), nil
}

// GetInventorySummary implements GET /orgs/{orgId}/inventory/summary.
func (s *Server) GetInventorySummary(ctx context.Context, req apigen.GetInventorySummaryRequestObject) (apigen.GetInventorySummaryResponseObject, error) {
	_, visible, allowed, err := s.inventoryCaller(ctx, req.OrgId, authz.AssetsRead, false)
	switch {
	case err != nil:
		return nil, err
	case !visible:
		return apigen.GetInventorySummary404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	case !allowed:
		return apigen.GetInventorySummary403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	m, err := s.Inventory.Summarize(ctx, req.OrgId)
	if err != nil {
		return nil, err
	}
	return apigen.GetInventorySummary200JSONResponse{
		Nodes: m.Nodes, AssetsActive: m.AssetsActive, AssetsDisabled: m.AssetsDisabled, AssetsWithoutAccount: m.AssetsWithoutAccount,
		AccountsActive: m.AccountsActive, AccountsPrivileged: m.AccountsPrivileged, AccountsWithoutSecret: m.AccountsWithoutSecret,
	}, nil
}
