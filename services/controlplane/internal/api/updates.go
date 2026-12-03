// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/updates"
)

// GetUpdateCheck implements GET /system/updates (ADR-0107): what the
// background check last found, for those who manage the installation's
// license and version. It never makes a request itself.
func (s *Server) GetUpdateCheck(ctx context.Context, _ apigen.GetUpdateCheckRequestObject) (apigen.GetUpdateCheckResponseObject, error) {
	c, err := s.installationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if !c.installer.Has(authz.InstallLicenseRead) {
		return apigen.GetUpdateCheck403ApplicationProblemPlusJSONResponse{ForbiddenApplicationProblemPlusJSONResponse: forbidden()}, nil
	}
	r := updates.Report{Status: updates.Disabled, Current: s.Version}
	if s.Updates != nil {
		r = s.Updates.Report()
	}
	out := apigen.UpdateCheck{Status: apigen.UpdateCheckStatus(r.Status), Current: r.Current}
	if r.Latest != "" {
		out.Latest = &r.Latest
	}
	if !r.CheckedAt.IsZero() {
		out.CheckedAt = &r.CheckedAt
	}
	return apigen.GetUpdateCheck200JSONResponse(out), nil
}
