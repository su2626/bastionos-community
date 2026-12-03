// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package authz

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// storeLink stores a supervision link as the Enterprise build makes one
// (SupervisionLinkEditor): the core keeps every link that exists in effect.
func (s *Service) storeLink(ctx context.Context, org uuid.UUID, l SupervisionLink, by uuid.UUID) (SupervisionLink, error) {
	l.ID, l.OrgID = uuid.Must(uuid.NewV7()), org
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO supervision_links (id, org_id, supervisor_user_id, supervisor_group_id, user_id, group_id, whole_org, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, l.ID, org, nilIfZero(l.SupervisorUser), nilIfZero(l.SupervisorGroup),
			nilIfZero(l.User), nilIfZero(l.Group), l.WholeOrg, nilIfZero(by)); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+LinkColumns+" WHERE l.org_id = $1 AND l.id = $2", org, l.ID)
		if err != nil {
			return err
		}
		l, err = pgx.CollectExactlyOneRow(rows, ScanLink)
		return err
	})
	return l, mapError(err)
}
