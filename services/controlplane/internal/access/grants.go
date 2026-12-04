// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package access

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Module grants (ADR-0075): access a premium module grants, such as an
// approved access request. A grant is an allow policy for one user on one
// account, managed by the module, with a required end.

// Bounds of a grant.
const (
	// MaxGrant is the longest a grant lasts.
	MaxGrant = 31 * 24 * time.Hour
	// MaxGrantDelay is how far ahead a grant may start.
	MaxGrantDelay = 30 * 24 * time.Hour
	// GrantPurgeAfter is how long an ended grant is kept.
	GrantPurgeAfter = 7 * 24 * time.Hour
)

var (
	moduleID  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	reference = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,80}$`)
)

// GrantInput is what a module asks.
type GrantInput struct {
	User, Account uuid.UUID
	Actions       []string
	// ValidFrom nil starts now.
	ValidFrom  *time.Time
	ValidUntil time.Time
	Reference  string
}

// ErrGrantInvalid is a grant outside its bounds.
var ErrGrantInvalid = fmt.Errorf("%w: grant", iam.ErrInvalid)

// CreateGrant creates a grant of module in org at now.
func (s *Store) CreateGrant(ctx context.Context, org uuid.UUID, module string, in GrantInput, now time.Time) (Policy, error) {
	start := now
	if in.ValidFrom != nil {
		start = *in.ValidFrom
	}
	switch {
	case !moduleID.MatchString(module), !reference.MatchString(in.Reference),
		in.User == uuid.Nil, in.Account == uuid.Nil, len(in.Actions) == 0,
		start.Before(now.Add(-time.Minute)), start.After(now.Add(MaxGrantDelay)),
		!in.ValidUntil.After(start), in.ValidUntil.Sub(start) > MaxGrant:
		return Policy{}, ErrGrantInvalid
	}
	for _, a := range in.Actions {
		if !slices.Contains(AllActions, a) {
			return Policy{}, ErrGrantInvalid
		}
	}
	until := in.ValidUntil
	pin := Input{
		Name:        module + " " + in.Reference,
		Description: "Granted by the " + module + " module.",
		Effect:      EffectAllow,
		Users:       []uuid.UUID{in.User},
		Accounts:    []uuid.UUID{in.Account},
		ValidFrom:   in.ValidFrom,
		ValidUntil:  &until,
		Actions:     in.Actions,
	}
	var p Policy
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		// The user is an active member and the account is the org's: the
		// foreign keys check the rest.
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM org_members m JOIN users u ON u.id = m.user_id
				WHERE m.org_id = $1 AND m.user_id = $2 AND u.status = 'active')
			AND EXISTS (SELECT 1 FROM accounts WHERE org_id = $1 AND id = $3)`, org, in.User, in.Account).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrUnknownReference
		}
		var err error
		p, err = createTx(ctx, tx, org, pin, module, in.Reference)
		return err
	})
	return p, err
}

// DeleteGrant deletes a grant of module: the access ends now, and so do
// the connections it authorized, at their next heartbeat (HoldsTx).
func (s *Store) DeleteGrant(ctx context.Context, org uuid.UUID, module string, id uuid.UUID) error {
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		p, err := getPolicy(ctx, tx, org, id)
		if err != nil {
			return err
		}
		if p.ManagedBy != module {
			return iam.ErrNotFound
		}
		if _, err := tx.Exec(ctx, "DELETE FROM access_policies WHERE org_id = $1 AND id = $2", org, id); err != nil {
			return err
		}
		return changed(ctx, tx, org, "delete", p)
	})
}

// Grants returns one page of the grants of module in org that have not
// ended at now, by ID.
func (s *Store) Grants(ctx context.Context, org uuid.UUID, module string, now time.Time, page iam.Page) ([]Policy, string, error) {
	limit := page.Limit
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	var out []Policy
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+policyColumns+` FROM access_policies p
			WHERE p.org_id = $1 AND p.managed_by = $2 AND p.valid_until > $3 AND p.id > $4 ORDER BY p.id LIMIT $5`,
			org, module, now, page.After, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scanPolicy)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = iam.EncodeCursor(out[len(out)-1].ID)
	}
	return out, next, nil
}

// PurgeEndedGrants deletes, in every organization, the module grants that
// ended before cutoff, with one audit event per organization.
func (s *Store) PurgeEndedGrants(ctx context.Context, cutoff time.Time) (int, error) {
	var orgs []uuid.UUID
	if err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	}); err != nil {
		return 0, err
	}
	total := 0
	var errs []error
	for _, org := range orgs {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `DELETE FROM access_policies WHERE org_id = $1 AND managed_by IS NOT NULL AND valid_until < $2`, org, cutoff)
			if err != nil || tag.RowsAffected() == 0 {
				return err
			}
			total += int(tag.RowsAffected())
			return audit.Append(ctx, tx, audit.Event{
				Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
				Actor: &audit.Actor{Type: audit.ActorSystem, Display: "controlplane"},
				Data: map[string]any{"resource": "access_policy", "action": "purge_ended_grants",
					"count": tag.RowsAffected(), "ended_before": cutoff.UTC().Format(time.RFC3339)},
			})
		})
		if err != nil {
			errs = append(errs, err)
		}
	}
	return total, errors.Join(errs...)
}
