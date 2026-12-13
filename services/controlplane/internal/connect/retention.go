// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Retention of session recordings (ADR-0082). A recording that ended
// before the cut-off has its object deleted from the bucket, then its row
// marked purged: the row stays, so the connection's history still shows
// that a recording existed and when it was purged.

// RecordingsPurged is audited for each batch of recordings purged.
const RecordingsPurged = "bastionos.audit.admin.recording_retention.purged/v1"

// RecordingPurged marks a recording whose object was deleted by retention.
const RecordingPurged = "purged"

// purgeBatch is how many recordings a purge handles per transaction.
const purgeBatch = 200

// ObjectDeleter deletes recording objects (objectstore.Store).
type ObjectDeleter interface {
	Delete(ctx context.Context, key string) error
}

// RecordingPurge is what a purge of one organization found and did.
type RecordingPurge struct {
	Org uuid.UUID `json:"org_id"`
	// Due and DueBytes: recordings older than the cut-off, not purged yet,
	// before the run.
	Due      int64 `json:"due"`
	DueBytes int64 `json:"due_bytes"`
	// Purged and PurgedBytes: recordings purged by this run.
	Purged      int64 `json:"purged"`
	PurgedBytes int64 `json:"purged_bytes"`
	// Refused: objects the bucket refused to delete (Object Lock, rights);
	// their recordings are kept and tried again at the next run.
	Refused int64  `json:"refused"`
	Error   string `json:"error,omitempty"`
}

type purgeRow struct {
	id     uuid.UUID
	status string
	key    string
	size   int64
}

// PurgeRecordings purges, or with apply false only counts, the recordings
// of org that ended before before. It needs the login that owns the
// schema: the application role cannot change recordings.
func PurgeRecordings(ctx context.Context, db *store.DB, objects ObjectDeleter, org uuid.UUID, before time.Time, apply bool) (RecordingPurge, error) {
	p := RecordingPurge{Org: org}
	err := db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(size_bytes), 0)::bigint FROM recordings
			WHERE org_id = $1 AND status <> 'purged' AND ended_at < $2`, org, before).Scan(&p.Due, &p.DueBytes)
	})
	if err != nil || !apply || p.Due == 0 {
		return p, err
	}
	if objects == nil {
		return p, fmt.Errorf("recording retention needs object storage (BASTION_S3_*)")
	}
	// Recordings whose object the bucket refused are left out of the next
	// batches of this run.
	// Never nil: NULL would match nothing in NOT (id = ANY($3)).
	refused := []uuid.UUID{}
	for {
		var rows []purgeRow
		err := db.InOrgAsOwner(ctx, org, func(tx pgx.Tx) error {
			r, err := tx.Query(ctx, `SELECT id, status, object_key, size_bytes FROM recordings
				WHERE org_id = $1 AND status <> 'purged' AND ended_at < $2 AND NOT (id = ANY($3))
				ORDER BY ended_at, id LIMIT $4`, org, before, refused, purgeBatch)
			if err != nil {
				return purgeError(err)
			}
			rows, err = pgx.CollectRows(r, func(row pgx.CollectableRow) (purgeRow, error) {
				var x purgeRow
				return x, row.Scan(&x.id, &x.status, &x.key, &x.size)
			})
			return err
		})
		if err != nil || len(rows) == 0 {
			return p, err
		}
		// Objects first, outside the transaction: a crash after a deletion
		// leaves a stored row whose object is gone, which the next run
		// deletes again (deleting nothing succeeds) and marks.
		var done []uuid.UUID
		var bytes int64
		for _, r := range rows {
			if r.status == RecordingStored {
				if err := objects.Delete(ctx, r.key); err != nil {
					if ctx.Err() != nil {
						return p, ctx.Err()
					}
					refused = append(refused, r.id)
					p.Refused++
					p.Error = err.Error()
					continue
				}
			}
			done = append(done, r.id)
			bytes += r.size
		}
		if len(done) > 0 {
			var purged int64
			err = db.InOrgAsOwner(ctx, org, func(tx pgx.Tx) error {
				tag, err := tx.Exec(ctx, `UPDATE recordings SET status = 'purged', purged_at = now()
					WHERE org_id = $1 AND id = ANY($2) AND status <> 'purged'`, org, done)
				if err != nil {
					return purgeError(err)
				}
				purged = tag.RowsAffected()
				// Their text goes with them (ADR-0122).
				if _, err := tx.Exec(ctx, "DELETE FROM recording_text WHERE org_id = $1 AND recording_id = ANY($2)", org, done); err != nil {
					return purgeError(err)
				}
				return audit.Append(ctx, tx, audit.Event{
					Schema: RecordingsPurged, Org: org, Outcome: audit.Success,
					Actor: &audit.Actor{Type: audit.ActorSystem, Display: "recording retention"},
					Data: map[string]any{"purged": purged, "bytes": bytes,
						"before": before.UTC().Format(time.RFC3339)},
				})
			})
			if err != nil {
				return p, err
			}
			p.Purged += purged
			p.PurgedBytes += bytes
		}
	}
}

func purgeError(err error) error {
	return fmt.Errorf("purge (the database login must own the schema, as the migration user does): %w", err)
}
