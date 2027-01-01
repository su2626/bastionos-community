// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package authz

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// OthersHold reports whether an active user other than user holds perm in
// org, or install in the installation.
func (s *Service) OthersHold(ctx context.Context, org, user uuid.UUID, perm, install Permission) (bool, error) {
	held, err := s.othersHoldIn(ctx, org, user, perm)
	if err != nil || held {
		return held, err
	}
	return s.othersHoldIn(ctx, store.SystemOrgID, user, install)
}

func (s *Service) othersHoldIn(ctx context.Context, org, user uuid.UUID, perm Permission) (bool, error) {
	var roles []string
	for _, r := range Roles() {
		for _, p := range RolePermissions(r, org == store.SystemOrgID) {
			if p == perm {
				roles = append(roles, string(r))
				break
			}
		}
	}
	var held bool
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		// The same members as Permissions: active, and never external ones
		// (ADR-0043).
		return tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM org_members m
			JOIN users u ON u.id = m.user_id AND u.status = 'active'
			JOIN role_bindings b ON b.org_id = m.org_id AND (b.user_id = m.user_id OR b.group_id IN (
				SELECT gm.group_id FROM group_members gm
				JOIN groups g ON g.org_id = gm.org_id AND g.id = gm.group_id AND g.status = 'active'
				WHERE gm.org_id = m.org_id AND gm.user_id = m.user_id))
			LEFT JOIN custom_roles c ON c.org_id = b.org_id AND c.id = b.custom_role_id
			WHERE m.org_id = $1 AND m.user_id <> $2 AND NOT m.external
			  AND (b.role = ANY($3::text[]) OR ($5 AND $4 = ANY(c.permissions))))`,
			org, user, roles, string(perm), Assignable(perm)).Scan(&held)
	})
	return held, err
}
