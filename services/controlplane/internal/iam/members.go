// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package iam

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Organization membership: what an organization sees of the installation's
// users. Every function here runs in the organization's scope.

// CreateMember creates a user and makes it a member of org, atomically.
func (s *Store) CreateMember(ctx context.Context, org uuid.UUID, c UserCreate) (User, error) {
	if org == uuid.Nil {
		return User{}, ErrNotFound
	}
	var u User
	err := s.inOrg(ctx, org, func(tx pgx.Tx) (err error) {
		u, err = CreateMemberTx(ctx, tx, org, c)
		return err
	})
	return u, err
}

// CreateMemberTx is CreateMember within tx, a transaction scoped to org,
// for callers that commit other writes with it.
func CreateMemberTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, c UserCreate) (User, error) {
	if err := validateUserCreate(&c); err != nil {
		return User{}, err
	}
	u, err := insertUser(ctx, tx, c)
	if err != nil {
		return User{}, mapError(err)
	}
	if _, err = tx.Exec(ctx, "INSERT INTO org_members (org_id, user_id) VALUES ($1, $2)", org, u.ID); err != nil {
		return User{}, mapError(err)
	}
	if err = changed(ctx, tx, store.SystemOrgID, "user", "create", u.ID, map[string]any{"username": u.Username}); err != nil {
		return User{}, err
	}
	return u, changed(ctx, tx, org, "member", "add", u.ID, nil)
}

// AddMember makes an existing user a member of org. It is idempotent; an
// unknown user returns ErrNotFound.
func (s *Store) AddMember(ctx context.Context, org, user uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO org_members (org_id, user_id) VALUES ($1, $2)
			ON CONFLICT DO NOTHING`, org, user)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return changed(ctx, tx, org, "member", "add", user, nil)
	})
}

// RemoveMember removes user from org, with their group memberships there,
// and revokes in the same transaction what they hold to connect in org:
// their database connection tokens and unredeemed terminal tickets.
// The user itself is kept. It returns ErrNotFound when user was not a
// member, and ErrLastAdmin when it is the last installation administrator.
func (s *Store) RemoveMember(ctx context.Context, org, user uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		admins := 0
		if org == store.SystemOrgID {
			var err error
			if admins, err = LockSystemAdmins(ctx, tx); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, "DELETE FROM org_members WHERE org_id = $1 AND user_id = $2", org, user)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if org == store.SystemOrgID {
			if err := RequireSystemAdmin(ctx, tx, admins); err != nil {
				return err
			}
		}
		tokens, tickets, err := RevokeOrgConnectionTokens(ctx, tx, org, user, now())
		if err != nil {
			return err
		}
		return changed(ctx, tx, org, "member", "remove", user, map[string]any{
			"database_tokens_revoked": tokens, "terminal_tickets_revoked": tickets})
	})
}

// GetMember returns user if it is a member of org, ErrNotFound otherwise.
func (s *Store) GetMember(ctx context.Context, org, user uuid.UUID) (User, error) {
	var u User
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+memberColumns+` FROM org_members m
			JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.user_id = $2`, org, user)
		if err != nil {
			return err
		}
		u, err = pgx.CollectExactlyOneRow(rows, scanMember)
		return err
	})
	return u, err
}

// ListMembers returns one page of the members of org in user creation
// order, optionally filtered by user status and by q, a part of the
// username or display name.
func (s *Store) ListMembers(ctx context.Context, org uuid.UUID, p Page, status, q string) ([]User, string, error) {
	if status != "" && !validStatus(status) {
		return nil, "", ErrInvalid
	}
	limit := p.limit()
	var out []User
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+memberColumns+` FROM org_members m
			JOIN users u ON u.id = m.user_id
			WHERE m.org_id = $1 AND u.id > $2 AND ($3 = '' OR u.status = $3)
			AND ($5 = '' OR u.username ILIKE $5 ESCAPE '\' OR u.display_name ILIKE $5 ESCAPE '\')
			ORDER BY u.id LIMIT $4`,
			org, p.After, status, limit+1, likePattern(q))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanMember)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	out, next := pageOf(out, limit, func(u User) uuid.UUID { return u.ID })
	return out, next, nil
}

// SetMemberExternal marks user external in org, or internal again
// (ADR-0043). An external member holds no role: marking a member who holds
// one directly returns ErrHoldsRole. Members of the system organization
// administer the installation and cannot be external (ErrInvalid). The
// member's row is locked, so that a role bound meanwhile is seen (role
// bindings lock it too).
func (s *Store) SetMemberExternal(ctx context.Context, org, user uuid.UUID, external bool) (User, error) {
	if org == store.SystemOrgID && external {
		return User{}, ErrInvalid
	}
	var u User
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var was bool
		err := tx.QueryRow(ctx, "SELECT external FROM org_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE", org, user).Scan(&was)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if external && !was {
			var holds bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM role_bindings WHERE org_id = $1 AND user_id = $2)",
				org, user).Scan(&holds); err != nil {
				return err
			}
			if holds {
				return ErrHoldsRole
			}
		}
		if external != was {
			if _, err := tx.Exec(ctx, "UPDATE org_members SET external = $3 WHERE org_id = $1 AND user_id = $2", org, user, external); err != nil {
				return err
			}
			if err := changed(ctx, tx, org, "member", "update", user, map[string]any{"external": external}); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, "SELECT "+memberColumns+` FROM org_members m
			JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 AND m.user_id = $2`, org, user)
		if err != nil {
			return err
		}
		u, err = pgx.CollectExactlyOneRow(rows, scanMember)
		return err
	})
	return u, err
}

// LockMember locks user's membership of org within tx and reports whether
// they are external. A role binding takes it before binding a role to a
// member, so that it cannot cross a marking (ADR-0043). It returns
// ErrNotFound when user is not a member.
func LockMember(ctx context.Context, tx pgx.Tx, org, user uuid.UUID) (external bool, err error) {
	err = tx.QueryRow(ctx, "SELECT external FROM org_members WHERE org_id = $1 AND user_id = $2 FOR SHARE", org, user).Scan(&external)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	return external, err
}
