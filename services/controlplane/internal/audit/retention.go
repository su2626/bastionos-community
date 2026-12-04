// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Retention (EP-AUD-05, ADR-0063) purges the oldest events of an
// organization's chain, as a whole prefix that ends at a signed
// checkpoint: the first event kept is signed, so verification starts from
// it. An event that an export destination has not received is never
// purged, nor one past the latest signed event kept in OpenBao, and a
// chain that does not verify is not purged at all.

// RetentionPurged is recorded in the organization's chain by each purge.
const RetentionPurged = "bastionos.audit.admin.audit_retention.purged/v1"

// MinRetention is the shortest duration retention accepts.
const MinRetention = 24 * time.Hour

// RetentionPlan is what a purge removes, or would remove, from an
// organization's chain.
type RetentionPlan struct {
	Org    uuid.UUID `json:"-"`
	First  int64     `json:"first"`  // first event stored before the purge, 0 when none
	Head   int64     `json:"head"`   // latest event
	Due    int64     `json:"due"`    // events older than the duration
	Cut    int64     `json:"cut"`    // first event kept after the purge
	Purged int64     `json:"purged"` // events removed (or that would be)
	// HeldBy names the export destination that has not received events
	// the duration would purge, "" when none holds the cut.
	HeldBy string `json:"held_by,omitempty"`
}

// Retention purges audit events. It needs the checkpoint keys and the
// anchors in OpenBao, and, to purge, a database login that owns the
// schema (the application role may not delete events).
type Retention struct {
	db      *store.DB
	Keys    KeySource
	Anchors Anchors
}

// NewRetention returns a retention on db, verifying with keys and the
// anchors a.
func NewRetention(db *store.DB, keys KeySource, a Anchors) *Retention {
	return &Retention{db: db, Keys: keys, Anchors: a}
}

// Purge removes org's events recorded before before, up to the latest
// signed checkpoint allowed (ADR-0063). With apply false, it only
// returns the plan. It fails with ErrBroken, purging nothing, when the
// chain or its checkpoints do not verify.
func (r *Retention) Purge(ctx context.Context, org uuid.UUID, before time.Time, apply bool) (RetentionPlan, error) {
	plan := RetentionPlan{Org: org}
	if r.Keys == nil || r.Anchors == nil {
		return plan, errors.New("audit retention needs signed checkpoints (OpenBao)")
	}
	pub, err := r.Keys.PublicKeys(ctx)
	if err != nil {
		return plan, err
	}
	keys := Keys(pub)
	anchor, err := LoadAnchor(ctx, r.Anchors, org)
	if err != nil {
		return plan, err
	}
	if _, err := VerifyIntegrity(ctx, r.db, org, keys, anchor); err != nil {
		return plan, fmt.Errorf("not purged: %w", err)
	}
	run := r.db.InOrg
	if apply {
		run = r.db.InOrgAsOwner
	}
	err = run(ctx, org, func(tx pgx.Tx) error {
		if apply {
			// Export destinations first: none is created, changed or
			// removed until the purge commits, so the cut sees every
			// destination committed before it (and writers that take the
			// chain's lock after a destination take them in this order).
			if _, err := tx.Exec(ctx, "LOCK TABLE audit_destinations IN SHARE MODE"); err != nil {
				return purgeError(err)
			}
			// Then the chain's lock: appends and checkpoints wait until the
			// purge commits.
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "bastionos:audit:"+org.String()); err != nil {
				return err
			}
		}
		if err := r.plan(ctx, tx, &plan, before, keys, anchor); err != nil || !apply || plan.Cut <= plan.First {
			return err
		}
		// The mark outside the database first: if the deletion then
		// fails, the chain still starts before it, which verifies.
		if err := r.Anchors.Retain(ctx, org, plan.Cut); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM audit_checkpoints WHERE org_id = $1 AND seq < $2", org, plan.Cut); err != nil {
			return purgeError(err)
		}
		tag, err := tx.Exec(ctx, "DELETE FROM audit_events WHERE org_id = $1 AND seq < $2", org, plan.Cut)
		if err != nil {
			return purgeError(err)
		}
		plan.Purged = tag.RowsAffected()
		return Append(ctx, tx, Event{
			Schema: RetentionPurged, Org: org, Outcome: Success,
			Actor: &Actor{Type: ActorSystem, Display: "audit retention"},
			Data: map[string]any{"first_kept": plan.Cut, "purged": plan.Purged,
				"before": before.UTC().Format(time.RFC3339), "previous_first": plan.First},
		})
	})
	if err != nil {
		return RetentionPlan{Org: org}, err
	}
	return plan, nil
}

// envelopeTime is the SQL expression of an event's time as its envelope
// records it.
const envelopeTime = "(convert_from(envelope, 'UTF8')::jsonb->>'time')::timestamptz"

func purgeError(err error) error {
	return fmt.Errorf("purge (the database login must own the schema, as the migration user does): %w", err)
}

// plan fills p: the first event to keep is the latest checkpoint, signed
// with keys, that stays before every event recorded from before on, every
// event an export destination has not received, and the latest signed
// event in the anchor.
func (r *Retention) plan(ctx context.Context, tx pgx.Tx, p *RetentionPlan, before time.Time, keys Keys, anchor *Anchor) error {
	org := p.Org
	var first, head *int64
	if err := tx.QueryRow(ctx, "SELECT min(seq), max(seq) FROM audit_events WHERE org_id = $1", org).Scan(&first, &head); err != nil {
		return err
	}
	if first == nil {
		return nil
	}
	p.First, p.Head, p.Cut = *first, *head, *first
	// The first event recorded from before on: everything before it is
	// due. Its time is read from the hashed envelope, not from the time
	// column, which the chain does not cover: an event whose column was
	// backdated is not purged early.
	var young *int64
	if err := tx.QueryRow(ctx, "SELECT min(seq) FROM audit_events WHERE org_id = $1 AND "+envelopeTime+" >= $2", org, before).Scan(&young); err != nil {
		return err
	}
	limit := p.Head + 1
	if young != nil {
		limit = *young
	}
	p.Due = limit - p.First
	// The first event a destination is owed: after its cursor, recorded
	// from its start on. Disabled and failing destinations count.
	var owed int64
	var name string
	err := tx.QueryRow(ctx, `SELECT e.seq, d.name FROM audit_destinations d
		LEFT JOIN audit_export_cursors c ON c.destination_id = d.id AND c.source_org = $1
		CROSS JOIN LATERAL (SELECT seq FROM audit_events WHERE org_id = $1 AND seq > coalesce(c.seq, 0)
			AND `+envelopeTime+` >= d.start_at ORDER BY seq LIMIT 1) e
		WHERE d.source_org = $1 OR d.source_org IS NULL
		ORDER BY e.seq, d.name LIMIT 1`, org).Scan(&owed, &name)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return err
	case owed < limit:
		limit, p.HeldBy = owed, name
	}
	if anchor != nil && anchor.Seq > 0 && anchor.Seq < limit {
		limit = anchor.Seq
	}
	// The latest checkpoint at or before limit that verifies.
	rows, err := tx.Query(ctx, `SELECT k.seq, k.hash, k.signed_at, k.key_version, k.signature, e.hash
		FROM audit_checkpoints k JOIN audit_events e ON e.org_id = k.org_id AND e.seq = k.seq
		WHERE k.org_id = $1 AND k.seq > $2 AND k.seq <= $3 ORDER BY k.seq DESC, k.signed_at DESC`, org, p.First, limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		cp := Checkpoint{Org: org}
		var stored []byte
		if err := rows.Scan(&cp.Seq, &cp.Hash, &cp.SignedAt, &cp.KeyVersion, &cp.Signature, &stored); err != nil {
			return err
		}
		if cp.Valid(keys) && bytes.Equal(cp.Hash, stored) {
			p.Cut = cp.Seq
			break
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	p.Purged = p.Cut - p.First
	return nil
}
