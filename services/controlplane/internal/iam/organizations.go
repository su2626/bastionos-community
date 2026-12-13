// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package iam

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Organization is a tenant (ADR-0004).
type Organization struct {
	ID          uuid.UUID
	Slug        string
	DisplayName string
	IsSystem    bool
	Status      string
	// SessionWatermark: the console draws a watermark over the
	// organization's sessions (ADR-0071).
	SessionWatermark bool
	// GuestShares: whether guest links exist, and whether guests may be
	// given control (ADR-0123): off, observe or control.
	GuestShares string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

var slugRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validDisplayName(s string) bool { n := len([]rune(s)); return n >= 1 && n <= 200 }

func validStatus(s string) bool { return s == StatusActive || s == StatusDisabled }

const orgColumns = "id, slug, display_name, is_system, status, session_watermark, guest_shares, created_at, updated_at"

func scanOrg(row pgx.CollectableRow) (Organization, error) {
	var o Organization
	err := row.Scan(&o.ID, &o.Slug, &o.DisplayName, &o.IsSystem, &o.Status, &o.SessionWatermark, &o.GuestShares, &o.CreatedAt, &o.UpdatedAt)
	return o, err
}

// CreateOrganization creates an active organization. The slug is
// immutable; a taken slug returns ErrConflict.
func (s *Store) CreateOrganization(ctx context.Context, slug, displayName string) (Organization, error) {
	var o Organization
	err := s.db.InSystem(ctx, func(tx pgx.Tx) (err error) {
		o, err = CreateOrganizationTx(ctx, tx, slug, displayName)
		return err
	})
	return o, err
}

// CreateOrganizationTx is CreateOrganization within tx, a system-scope
// transaction (store.DB.InSystem), for callers that commit other writes
// with it.
func CreateOrganizationTx(ctx context.Context, tx pgx.Tx, slug, displayName string) (Organization, error) {
	displayName = strings.TrimSpace(displayName)
	if !slugRE.MatchString(slug) || !validDisplayName(displayName) {
		return Organization{}, ErrInvalid
	}
	rows, err := tx.Query(ctx, `INSERT INTO organizations (id, slug, display_name)
		VALUES ($1, $2, $3) RETURNING `+orgColumns, newID(), slug, displayName)
	if err != nil {
		return Organization{}, mapError(err)
	}
	o, err := pgx.CollectExactlyOneRow(rows, scanOrg)
	if err != nil {
		return Organization{}, mapError(err)
	}
	return o, changed(ctx, tx, store.SystemOrgID, "organization", "create", o.ID, map[string]any{"slug": o.Slug})
}

// GetOrganization returns one organization.
func (s *Store) GetOrganization(ctx context.Context, id uuid.UUID) (Organization, error) {
	var o Organization
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+orgColumns+" FROM organizations WHERE id = $1", id)
		if err != nil {
			return err
		}
		o, err = pgx.CollectExactlyOneRow(rows, scanOrg)
		return err
	})
	return o, mapError(err)
}

// GetOrganizationBySlug returns the organization with slug.
func (s *Store) GetOrganizationBySlug(ctx context.Context, slug string) (Organization, error) {
	if !slugRE.MatchString(slug) {
		return Organization{}, ErrNotFound
	}
	var o Organization
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+orgColumns+" FROM organizations WHERE slug = $1", slug)
		if err != nil {
			return err
		}
		o, err = pgx.CollectExactlyOneRow(rows, scanOrg)
		return err
	})
	return o, mapError(err)
}

// ListOrganizations returns one page of organizations in creation order,
// optionally filtered by status, and the cursor of the next page.
func (s *Store) ListOrganizations(ctx context.Context, p Page, status string) ([]Organization, string, error) {
	if status != "" && !validStatus(status) {
		return nil, "", ErrInvalid
	}
	limit := p.limit()
	var out []Organization
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+orgColumns+` FROM organizations
			WHERE id > $1 AND ($2 = '' OR status = $2) ORDER BY id LIMIT $3`, p.After, status, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanOrg)
		return err
	})
	if err != nil {
		return nil, "", mapError(err)
	}
	out, next := pageOf(out, limit, func(o Organization) uuid.UUID { return o.ID })
	return out, next, nil
}

// OrganizationUpdate holds the fields to change; nil fields are kept.
type OrganizationUpdate struct {
	DisplayName      *string
	Status           *string
	SessionWatermark *bool
	GuestShares      *string
}

// UpdateOrganization renames, disables or re-enables an organization.
// Disabling the system organization returns ErrSystemOrganization.
func (s *Store) UpdateOrganization(ctx context.Context, id uuid.UUID, u OrganizationUpdate) (Organization, error) {
	if u.DisplayName == nil && u.Status == nil && u.SessionWatermark == nil && u.GuestShares == nil {
		return Organization{}, ErrInvalid
	}
	if g := u.GuestShares; g != nil && *g != "off" && *g != "observe" && *g != "control" {
		return Organization{}, ErrInvalid
	}
	if u.DisplayName != nil {
		v := strings.TrimSpace(*u.DisplayName)
		if !validDisplayName(v) {
			return Organization{}, ErrInvalid
		}
		u.DisplayName = &v
	}
	if u.Status != nil && !validStatus(*u.Status) {
		return Organization{}, ErrInvalid
	}
	if id == store.SystemOrgID && u.Status != nil && *u.Status != StatusActive {
		return Organization{}, ErrSystemOrganization
	}
	var o Organization
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE organizations SET
				display_name = COALESCE($2, display_name),
				status = COALESCE($3, status),
				session_watermark = COALESCE($5, session_watermark),
				guest_shares = COALESCE($6, guest_shares),
				updated_at = $4
			WHERE id = $1 RETURNING `+orgColumns, id, u.DisplayName, u.Status, now(), u.SessionWatermark, u.GuestShares)
		if err != nil {
			return err
		}
		if o, err = pgx.CollectExactlyOneRow(rows, scanOrg); err != nil {
			return err
		}
		extra := map[string]any{"fields": fieldNames(map[string]bool{"display_name": u.DisplayName != nil, "status": u.Status != nil,
			"session_watermark": u.SessionWatermark != nil, "guest_shares": u.GuestShares != nil})}
		if u.Status != nil {
			extra["status"] = *u.Status
		}
		if u.SessionWatermark != nil {
			extra["session_watermark"] = *u.SessionWatermark
		}
		if u.GuestShares != nil {
			extra["guest_shares"] = *u.GuestShares
		}
		return changed(ctx, tx, store.SystemOrgID, "organization", "update", o.ID, extra)
	})
	return o, mapError(err)
}

// FirstOrganization is the installation's first active organization other
// than the system one, by creation: the one a Community build keeps fully
// usable when an installation holds several (ADR-0116). ok is false when
// there is none.
func (s *Store) FirstOrganization(ctx context.Context) (id uuid.UUID, ok bool, err error) {
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT id FROM organizations WHERE NOT is_system AND status = 'active'
			ORDER BY created_at, id LIMIT 1`).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		ok = err == nil
		return err
	})
	return id, ok, err
}

// InstallationOrganization is the organization `main` of a fresh
// installation, under the conditions of migration 0087: it is active, it
// is the only active organization besides the system one, and it has no
// member and no role binding yet (nobody has started using it). ok is
// false otherwise: a `main` that was disabled, an installation holding
// several organizations, or an organization already in use is never the
// one the first administrator is given.
func (s *Store) InstallationOrganization(ctx context.Context) (id uuid.UUID, ok bool, err error) {
	var candidate uuid.UUID
	err = s.db.InSystem(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT o.id FROM organizations o
			WHERE o.slug = 'main' AND NOT o.is_system AND o.status = 'active'
			  AND NOT EXISTS (SELECT 1 FROM organizations x WHERE NOT x.is_system AND x.status = 'active' AND x.id <> o.id)`).Scan(&candidate)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil || candidate == uuid.Nil {
		return uuid.Nil, false, err
	}
	// Members and role bindings are tenant rows: they are only visible in
	// the organization's own scope.
	var used bool
	err = s.db.InOrg(ctx, candidate, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_members WHERE org_id = $1)
			OR EXISTS (SELECT 1 FROM role_bindings WHERE org_id = $1)`, candidate).Scan(&used)
	})
	if err != nil || used {
		return uuid.Nil, false, err
	}
	return candidate, true, nil
}
