// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package iam

import (
	"context"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// User is a human identity of the installation (ADR-0004). It belongs to
// organizations through memberships (members.go).
type User struct {
	ID          uuid.UUID
	Username    string
	DisplayName string
	Email       string // empty when unknown
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	DisabledAt  *time.Time
	// External is set when the user was read as a member of an
	// organization that marked them external (ADR-0043).
	External bool
}

// UserCreate describes a new user. Username is case-insensitive and stored
// in lower case; it is unique in the installation and immutable.
type UserCreate struct {
	Username    string
	DisplayName string
	Email       string
}

var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,127}$`)

func normalizeUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func normalizeEmail(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", true
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s || len(s) > 320 {
		return "", false
	}
	return s, true
}

const userColumns = "u.id, u.username, u.display_name, coalesce(u.email, ''), u.status, u.created_at, u.updated_at, u.disabled_at"

// memberColumns are userColumns and the membership's own, for queries
// that join org_members m.
const memberColumns = userColumns + ", m.external"

func scanMember(row pgx.CollectableRow) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Status, &u.CreatedAt, &u.UpdatedAt, &u.DisabledAt, &u.External)
	return u, err
}

func scanUser(row pgx.CollectableRow) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Status, &u.CreatedAt, &u.UpdatedAt, &u.DisabledAt)
	return u, err
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func validateUserCreate(c *UserCreate) error {
	c.Username = normalizeUsername(c.Username)
	c.DisplayName = strings.TrimSpace(c.DisplayName)
	email, ok := normalizeEmail(c.Email)
	if !ok || !usernameRE.MatchString(c.Username) || !validDisplayName(c.DisplayName) {
		return ErrInvalid
	}
	c.Email = email
	return nil
}

func insertUser(ctx context.Context, tx pgx.Tx, c UserCreate) (User, error) {
	rows, err := tx.Query(ctx, `INSERT INTO users AS u (id, username, display_name, email)
		VALUES ($1, $2, $3, $4) RETURNING `+userColumns, newID(), c.Username, c.DisplayName, nullable(c.Email))
	if err != nil {
		return User{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanUser)
}

// CreateUser creates an active user that belongs to no organization yet.
// A taken username returns ErrConflict. Organization administrators use
// CreateMember instead.
func (s *Store) CreateUser(ctx context.Context, c UserCreate) (User, error) {
	if err := validateUserCreate(&c); err != nil {
		return User{}, err
	}
	var u User
	err := s.db.InSystem(ctx, func(tx pgx.Tx) (err error) {
		if u, err = insertUser(ctx, tx, c); err != nil {
			return err
		}
		return changed(ctx, tx, store.SystemOrgID, "user", "create", u.ID, map[string]any{"username": u.Username})
	})
	return u, mapError(err)
}

// GetUser returns one user of the installation, whatever its
// organizations. Organization-scoped callers use GetMember.
func (s *Store) GetUser(ctx context.Context, id uuid.UUID) (User, error) {
	return s.oneUser(ctx, "u.id = $1", id)
}

// GetUserByUsername returns the user who signs in as username, whatever its
// case, its accents or its Windows form (CanonicalUsername).
func (s *Store) GetUserByUsername(ctx context.Context, username string) (User, error) {
	username, err := s.CanonicalUsername(ctx, username)
	if err != nil {
		return User{}, err
	}
	if !usernameRE.MatchString(username) {
		return User{}, ErrNotFound
	}
	return s.oneUser(ctx, "u.username = $1", username)
}

func (s *Store) oneUser(ctx context.Context, where string, arg any) (User, error) {
	var u User
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+userColumns+" FROM users u WHERE "+where, arg) // #nosec G202 -- where is a constant condition (GetUser, GetUserByUsername), its value bound as $1
		if err != nil {
			return err
		}
		u, err = pgx.CollectExactlyOneRow(rows, scanUser)
		return err
	})
	return u, mapError(err)
}

// ListUsers returns one page of all users of the installation in creation
// order, optionally filtered by status. Organization-scoped callers use
// ListMembers.
func (s *Store) ListUsers(ctx context.Context, p Page, status, q string) ([]User, string, error) {
	if status != "" && !validStatus(status) {
		return nil, "", ErrInvalid
	}
	limit := p.limit()
	var out []User
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+userColumns+` FROM users u
			WHERE u.id > $1 AND ($2 = '' OR u.status = $2)
			AND ($4 = '' OR u.username ILIKE $4 ESCAPE '\' OR u.display_name ILIKE $4 ESCAPE '\' OR coalesce(u.email, '') ILIKE $4 ESCAPE '\')
			ORDER BY u.id LIMIT $3`, p.After, status, limit+1, likePattern(q))
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanUser)
		return err
	})
	if err != nil {
		return nil, "", mapError(err)
	}
	out, next := pageOf(out, limit, func(u User) uuid.UUID { return u.ID })
	return out, next, nil
}

// UserUpdate holds the fields to change; nil fields are kept. An empty
// Email clears it. Status is "active" or "disabled".
type UserUpdate struct {
	DisplayName *string
	Email       *string
	Status      *string
}

// UpdateUser changes a user's profile and status in one transaction, so a
// refused status change (ErrLastAdmin) leaves the profile untouched too.
// Users are never deleted, so audit events keep resolving them; a disabled
// user can start nothing new. Disabling a user revokes their sessions in
// the same transaction, so re-enabling does not revive them.
func (s *Store) UpdateUser(ctx context.Context, id uuid.UUID, up UserUpdate) (User, error) {
	var u User
	// In the system organization's scope, to see its role bindings.
	err := s.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) (err error) {
		u, err = UpdateUserTx(ctx, tx, id, up)
		return err
	})
	return u, mapError(err)
}

// UpdateUserTx is UpdateUser inside tx, for a caller that must commit other
// rows with the change. It takes the system organization's scope for its
// work and gives the caller's scope back.
func UpdateUserTx(ctx context.Context, tx pgx.Tx, id uuid.UUID, up UserUpdate) (User, error) {
	if up.DisplayName == nil && up.Email == nil && up.Status == nil {
		return User{}, ErrInvalid
	}
	if up.DisplayName != nil {
		v := strings.TrimSpace(*up.DisplayName)
		if !validDisplayName(v) {
			return User{}, ErrInvalid
		}
		up.DisplayName = &v
	}
	setEmail, email := up.Email != nil, ""
	if setEmail {
		var ok bool
		if email, ok = normalizeEmail(*up.Email); !ok {
			return User{}, ErrInvalid
		}
	}
	if up.Status != nil && !validStatus(*up.Status) {
		return User{}, ErrInvalid
	}
	var prev string
	if err := tx.QueryRow(ctx, "SELECT coalesce(current_setting('bastionos.org_id', true), '')").Scan(&prev); err != nil {
		return User{}, err
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.org_id', $1, true)", store.SystemOrgID.String()); err != nil {
		return User{}, err
	}
	var u User
	err := func() error {
		admins := 0
		if up.Status != nil && *up.Status == StatusDisabled {
			var err error
			if admins, err = LockSystemAdmins(ctx, tx); err != nil {
				return err
			}
		}
		if up.DisplayName != nil || setEmail {
			rows, err := tx.Query(ctx, `UPDATE users AS u SET
					display_name = COALESCE($2, display_name),
					email = CASE WHEN $3 THEN $4 ELSE email END,
					updated_at = $5
				WHERE u.id = $1 RETURNING `+userColumns,
				id, up.DisplayName, setEmail, nullable(email), now())
			if err != nil {
				return err
			}
			if u, err = pgx.CollectExactlyOneRow(rows, scanUser); err != nil {
				return err
			}
		}
		// Audit events are appended last, after every row lock this
		// transaction takes (users, sessions), in the same order as the
		// other writers, so the audit chain lock cannot deadlock with them.
		profileChanged := func() error {
			if up.DisplayName == nil && !setEmail {
				return nil
			}
			return changed(ctx, tx, store.SystemOrgID, "user", "update", id,
				map[string]any{"fields": fieldNames(map[string]bool{"display_name": up.DisplayName != nil, "email": setEmail})})
		}
		if up.Status == nil {
			return profileChanged()
		}
		status := *up.Status
		rows, err := tx.Query(ctx, `UPDATE users AS u SET
				status = $2,
				disabled_at = CASE WHEN $2 = 'disabled' THEN $3::timestamptz ELSE NULL END,
				updated_at = $3
			WHERE u.id = $1 RETURNING `+userColumns, id, status, now())
		if err != nil {
			return err
		}
		if u, err = pgx.CollectExactlyOneRow(rows, scanUser); err != nil {
			return err
		}
		extra := map[string]any{"status": status}
		if status == StatusDisabled {
			tag, err := tx.Exec(ctx, "UPDATE sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL", id, now())
			if err != nil {
				return err
			}
			extra["sessions_revoked"] = tag.RowsAffected()
			// API tokens die with the account: re-enabling it must not
			// bring back secrets handed out before.
			tag, err = tx.Exec(ctx, "UPDATE api_tokens SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL", id, now())
			if err != nil {
				return err
			}
			extra["api_tokens_revoked"] = tag.RowsAffected()
			// So do the SSH keys (ADR-0161).
			if tag, err = tx.Exec(ctx, "DELETE FROM user_ssh_keys WHERE user_id = $1", id); err != nil {
				return err
			}
			extra["ssh_keys_removed"] = tag.RowsAffected()
			// The scope is the system organization's here and is put back
			// by RevokeConnectionTokens.
			if extra["database_tokens_revoked"], extra["terminal_tickets_revoked"], err = RevokeConnectionTokens(ctx, tx, id, now()); err != nil {
				return err
			}
			if err := RequireSystemAdmin(ctx, tx, admins); err != nil {
				return err
			}
		}
		if err := profileChanged(); err != nil {
			return err
		}
		return changed(ctx, tx, store.SystemOrgID, "user", "set_status", id, extra)
	}()
	if err != nil {
		return User{}, mapError(err)
	}
	if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.org_id', $1, true)", prev); err != nil {
		return User{}, err
	}
	return u, nil
}

// SetUserStatus disables or re-enables a user in the whole installation
// (see UpdateUser).
func (s *Store) SetUserStatus(ctx context.Context, id uuid.UUID, status string) (User, error) {
	return s.UpdateUser(ctx, id, UserUpdate{Status: &status})
}

// InOtherOrganization reports whether user belongs to an organization other
// than org, active or not (see migration 0021).
func (s *Store) InOtherOrganization(ctx context.Context, user, org uuid.UUID) (bool, error) {
	var found bool
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT bastionos_user_in_other_org($1, $2)", user, org).Scan(&found)
	})
	return found, mapError(err)
}

// UserOrganizations returns the active organizations user belongs to, in
// ID order. It is the only read across organizations (see migration 0002).
func (s *Store) UserOrganizations(ctx context.Context, user uuid.UUID) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT bastionos_user_organizations($1)", user)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	return out, mapError(err)
}

// likePattern is a case-insensitive "contains q" pattern for ILIKE, with
// the pattern characters of q escaped; empty for an empty q.
func likePattern(q string) string {
	q = strings.TrimSpace(q)
	if q == "" {
		return ""
	}
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(q) + "%"
}
