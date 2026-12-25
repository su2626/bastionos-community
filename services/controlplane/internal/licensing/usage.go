// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package licensing

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/usagereport"
)

// UsageReport measures the report exported by hand, and what DailyReport
// sends to the Control Center (ADR-0133):
// the stored license, the installation ID and three counts, the same as
// the seats and the asset cap count. It returns nil when there is nothing
// to report: no license, one that no longer verifies, or a Community one.
func (s *Store) UsageReport(ctx context.Context, version string) (*usagereport.Report, error) {
	rep, _, err := s.usageReport(ctx, version)
	return rep, err
}

// usageReport is UsageReport with the state it was measured from.
func (s *Store) usageReport(ctx context.Context, version string) (*usagereport.Report, State, error) {
	st, err := s.State(ctx)
	if err != nil {
		return nil, st, err
	}
	if st.Status == StatusNone || st.Status == StatusInvalid || st.Edition == "" || st.Edition == license.EditionCommunity {
		return nil, st, nil
	}
	doc, err := s.Document(ctx)
	if err != nil || doc == nil {
		return nil, st, err
	}
	var orgs int
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM organizations WHERE status = 'active'`).Scan(&orgs)
	}); err != nil {
		return nil, st, err
	}
	return &usagereport.Report{Format: usagereport.Format, License: string(doc), InstallationID: st.InstallationID.String(),
		MeasuredAt: s.now().UTC(), Version: version, PrivilegedUsers: st.Seats.Used, Assets: st.Assets.Used, Organizations: orgs}, st, nil
}
