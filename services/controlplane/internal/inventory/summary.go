// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Summary counts the inventory of an organization, for dashboards.
type Summary struct {
	Nodes          int
	AssetsActive   int
	AssetsDisabled int
	// AssetsWithoutAccount counts active assets with no active account:
	// nobody can connect to them through the bastion yet.
	AssetsWithoutAccount  int
	AccountsActive        int
	AccountsPrivileged    int // active and privileged
	AccountsWithoutSecret int // active, with no secret stored
}

// Summarize counts the inventory of org.
func (s *Store) Summarize(ctx context.Context, org uuid.UUID) (Summary, error) {
	var m Summary
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM nodes WHERE org_id = $1),
				(SELECT count(*) FROM assets WHERE org_id = $1 AND status = 'active'),
				(SELECT count(*) FROM assets WHERE org_id = $1 AND status = 'disabled'),
				(SELECT count(*) FROM assets a WHERE a.org_id = $1 AND a.status = 'active' AND NOT EXISTS (
					SELECT 1 FROM accounts c WHERE c.org_id = a.org_id AND c.asset_id = a.id AND c.status = 'active')),
				(SELECT count(*) FROM accounts WHERE org_id = $1 AND status = 'active'),
				(SELECT count(*) FROM accounts WHERE org_id = $1 AND status = 'active' AND privileged),
				(SELECT count(*) FROM accounts WHERE org_id = $1 AND status = 'active' AND secret_ref IS NULL)`, org).
			Scan(&m.Nodes, &m.AssetsActive, &m.AssetsDisabled, &m.AssetsWithoutAccount,
				&m.AccountsActive, &m.AccountsPrivileged, &m.AccountsWithoutSecret)
	})
	return m, err
}
