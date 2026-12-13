// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package iam is the identity repository of the control plane (EP-IAM-01):
// organizations, users, organization memberships, groups and group
// memberships.
//
// Users are global to the installation and belong to organizations through
// memberships (ADR-0004). Organization-scoped functions run in a store
// transaction scoped to that organization (store.DB.InOrg), so PostgreSQL
// row-level security applies on top of the explicit org_id predicates;
// organizations and installation-wide user management run in the system
// scope. Callers are responsible for authorization (EP-AUTHZ-01);
// this package only enforces data invariants.
package iam

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Errors returned by the repository. They never wrap database messages,
// which can quote submitted values.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflicts with an existing resource")
	ErrInvalid  = errors.New("invalid value")
	// ErrHoldsRole: a member who holds a role cannot be marked external
	// (ADR-0043).
	ErrHoldsRole = errors.New("the member holds a role")
	// ErrSystemOrganization is returned for changes the system organization
	// refuses (it cannot be disabled).
	ErrSystemOrganization = errors.New("the system organization cannot be disabled")
	// ErrLastAdmin is returned by a change that would leave the system
	// organization without an active user bound to org_admin.
	ErrLastAdmin = errors.New("the system organization must keep at least one administrator bound directly to a user")
)

// Status of an organization, user or group.
const (
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// Membership sources: granted by an administrator, synchronized from a
// directory, or given by an identity provider's groups at login. They are
// separate rows, so a sync never removes a manual grant.
const (
	MembershipManual    = "manual"
	MembershipDirectory = "directory"
	MembershipSSO       = "sso"
)

// Store is the identity repository.
type Store struct{ db *store.DB }

// New returns a repository on db.
func New(db *store.DB) *Store { return &Store{db: db} }

// Page bounds a list. After is the last ID of the previous page.
type Page struct {
	Limit int
	After uuid.UUID
}

const (
	defaultLimit = 50
	maxLimit     = 500
)

func (p Page) limit() int {
	switch {
	case p.Limit <= 0:
		return defaultLimit
	case p.Limit > maxLimit:
		return maxLimit
	}
	return p.Limit
}

// EncodeCursor returns the opaque API cursor for the last ID of a page.
func EncodeCursor(id uuid.UUID) string { return base64.RawURLEncoding.EncodeToString(id[:]) }

// DecodeCursor parses a cursor produced by EncodeCursor.
func DecodeCursor(s string) (uuid.UUID, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 16 {
		return uuid.Nil, ErrInvalid
	}
	return uuid.UUID(b), nil
}

// newID returns a time-ordered UUIDv7, so keyset pagination by ID follows
// creation order.
func newID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

// LockSystemAdmins serializes, until tx ends, the changes that may remove
// the last installation administrator, and returns how many there are
// before the change. tx must be scoped to the system organization.
// authz.Unbind takes the same lock.
func LockSystemAdmins(ctx context.Context, tx pgx.Tx) (int, error) {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('bastionos:role_bindings:' || $1::text))", store.SystemOrgID); err != nil {
		return 0, err
	}
	return countSystemAdmins(ctx, tx)
}

// countSystemAdmins counts the active users bound directly to org_admin in
// the system organization.
func countSystemAdmins(ctx context.Context, tx pgx.Tx) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM role_bindings b JOIN users u ON u.id = b.user_id AND u.status = 'active'
		WHERE b.org_id = $1 AND b.role = 'org_admin'`, store.SystemOrgID).Scan(&n)
	return n, err
}

// RequireSystemAdmin returns ErrLastAdmin when the change made in tx took
// the count of installation administrators from before (as returned by
// LockSystemAdmins) down to zero. An installation that has none yet, before
// the first break-glass password, is not blocked.
func RequireSystemAdmin(ctx context.Context, tx pgx.Tx, before int) error {
	if before == 0 {
		return nil
	}
	left, err := countSystemAdmins(ctx, tx)
	if err != nil {
		return err
	}
	if left == 0 {
		return ErrLastAdmin
	}
	return nil
}

// changed records an administrative change in tx: the resource, the
// action, its identifier and, in extra, names of changed fields or other
// non-sensitive detail.
func changed(ctx context.Context, tx pgx.Tx, org uuid.UUID, resource, action string, id any, extra map[string]any) error {
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
		Target: map[string]string{resource + "_id": fmt.Sprint(id)},
		Data:   audit.Change(resource, action, id, extra),
	})
}

// fieldNames lists the fields of an update that are set.
func fieldNames(fields map[string]bool) []string {
	out := []string{}
	for _, k := range []string{"display_name", "email", "name", "description", "status", "session_watermark", "guest_shares"} {
		if fields[k] {
			out = append(out, k)
		}
	}
	return out
}

// mapError converts PostgreSQL errors into repository errors.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505": // unique_violation
			return ErrConflict
		case "23503": // foreign_key_violation: referenced row absent or in another organization
			return ErrNotFound
		case "23514", "22001", "22P02": // check_violation, string too long, invalid text
			return ErrInvalid
		}
		return fmt.Errorf("database error %s", pg.Code)
	}
	return err
}

// pageOf trims a result fetched with limit+1 rows and returns the cursor of
// the next page, if any.
func pageOf[T any](items []T, limit int, id func(T) uuid.UUID) ([]T, string) {
	if len(items) <= limit {
		return items, ""
	}
	items = items[:limit]
	return items, EncodeCursor(id(items[len(items)-1]))
}

func now() time.Time { return time.Now().UTC() }

func (s *Store) inOrg(ctx context.Context, org uuid.UUID, fn func(pgx.Tx) error) error {
	if org == uuid.Nil {
		return ErrNotFound
	}
	return mapError(s.db.InOrg(ctx, org, fn))
}
