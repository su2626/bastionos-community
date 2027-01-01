// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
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

// ObjectEraser deletes recording objects with their older versions
// (objectstore.Store).
type ObjectEraser interface {
	Erase(ctx context.Context, key string) error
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
	// Handed: recordings in a storage chosen in the console (ADR-0166),
	// left to the control plane, which alone opens its secret.
	Handed int64 `json:"handed_to_control_plane,omitempty"`
}

type purgeRow struct {
	id     uuid.UUID
	status string
	key    string
	size   int64
}

// PurgeRecordings purges, or with apply false only counts, the recordings
// of org that ended before before. It needs the login that owns the
// schema: the application role cannot change recordings. objects is the
// installation's own storage; the recordings kept elsewhere are marked for
// PurgeRequested.
func PurgeRecordings(ctx context.Context, db *store.DB, objects ObjectDeleter, org uuid.UUID, before time.Time, apply bool) (RecordingPurge, error) {
	p := RecordingPurge{Org: org}
	err := db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(size_bytes), 0)::bigint FROM recordings
			WHERE org_id = $1 AND status <> 'purged' AND ended_at < $2`, org, before).Scan(&p.Due, &p.DueBytes)
	})
	if err != nil || !apply || p.Due == 0 {
		return p, err
	}
	if err := db.InOrgAsOwner(ctx, org, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE recordings SET purge_requested_at = now() WHERE org_id = $1 AND status <> 'purged'
			AND ended_at < $2 AND (storage_id IS NOT NULL OR copy_left) AND purge_requested_at IS NULL`, org, before)
		if err != nil {
			return purgeError(err)
		}
		p.Handed = tag.RowsAffected()
		return nil
	}); err != nil {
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
				AND storage_id IS NULL AND NOT copy_left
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
					WHERE org_id = $1 AND id = ANY($2) AND status <> 'purged' AND storage_id IS NULL AND NOT copy_left`, org, done)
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

const (
	// purgeTick is how often the purges retention asked for are looked for,
	// and purgeRetry how long one the bucket refused waits.
	purgeTick  = time.Minute
	purgeRetry = time.Hour
)

// PurgeRequestedEvery runs PurgeRequested every minute until ctx ends.
func (s *Service) PurgeRequestedEvery(ctx context.Context, log *slog.Logger) {
	t := time.NewTicker(purgeTick)
	defer t.Stop()
	var notBefore time.Time
	for {
		if started := time.Now(); started.After(notBefore) {
			n, err := s.PurgeRequested(ctx)
			if n > 0 || err != nil {
				s.Tasks.Done(ctx, tasks.RecordingRetention, started, n, err)
			}
			if n > 0 {
				log.InfoContext(ctx, "recordings purge", "purged", n)
			}
			if err != nil && ctx.Err() == nil {
				notBefore = started.Add(purgeRetry)
				log.ErrorContext(ctx, "recordings purge failed, it will be tried again", "error", err.Error())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// PurgeRequested deletes the recordings retention asked to purge in the
// storages chosen in the console (ADR-0166), whose secret only the control
// plane opens. Those the bucket refuses to delete are kept, and tried again
// at the next run. It returns how many were purged.
func (s *Service) PurgeRequested(ctx context.Context) (int, error) {
	orgs, err := s.organizations(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	var errs []error
	for _, org := range orgs {
		n, err := s.purgeRequested(ctx, org)
		total += n
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return total, errors.Join(errs...)
}

func (s *Service) purgeRequested(ctx context.Context, org uuid.UUID) (int, error) {
	type row struct {
		id     uuid.UUID
		status string
		objs   []object
	}
	total := 0
	refused := []uuid.UUID{} // never nil: NOT (id = ANY(NULL)) matches nothing
	var refusal error
	for {
		var due []row
		if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id, status, object_key, coalesce(storage_id, $4), copy_left, coalesce(copy_left_in, $4)
				FROM recordings WHERE org_id = $1 AND purge_requested_at IS NOT NULL AND status <> 'purged' AND NOT (id = ANY($2))
				ORDER BY id LIMIT $3`, org, refused, purgeBatch, uuid.Nil)
			if err != nil {
				return err
			}
			due, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
				var x row
				var o, left object
				var copyLeft bool
				err := r.Scan(&x.id, &x.status, &o.key, &o.storage, &copyLeft, &left.storage)
				x.objs = []object{o}
				if copyLeft {
					left.key = o.key
					x.objs = append(x.objs, left)
				}
				return x, err
			})
			return err
		}); err != nil {
			return total, err
		}
		if len(due) == 0 {
			break
		}
		// Objects first, as PurgeRecordings does.
		var ids []uuid.UUID
		var places []*uuid.UUID
		for _, r := range due {
			if r.status == RecordingStored {
				if err := s.purgeObjects(ctx, r.objs); err != nil {
					if ctx.Err() != nil {
						return total, ctx.Err()
					}
					refused, refusal = append(refused, r.id), err
					continue
				}
			}
			ids, places = append(ids, r.id), append(places, placeID(r.objs[0].storage))
		}
		if len(ids) == 0 {
			continue
		}
		var purged, bytes int64
		if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, "SELECT purged, bytes FROM bastionos_recordings_purged($1, $2, $3)", org, ids, places).Scan(&purged, &bytes); err != nil {
				return err
			}
			if purged == 0 {
				return nil
			}
			return audit.Append(ctx, tx, audit.Event{Schema: RecordingsPurged, Org: org, Outcome: audit.Success,
				Actor: &audit.Actor{Type: audit.ActorSystem, Display: "recording retention"},
				Data:  map[string]any{"purged": purged, "bytes": bytes}})
		}); err != nil {
			return total, err
		}
		total += int(purged)
	}
	if refusal != nil {
		return total, fmt.Errorf("%d recordings kept, their storage did not delete them: %w", len(refused), refusal)
	}
	return total, nil
}

// purgeObjects deletes objects as retention does: on a bucket with
// versioning, its lifecycle removes the older versions.
func (s *Service) purgeObjects(ctx context.Context, objects []object) error {
	for _, o := range objects {
		var in ObjectDeleter
		if o.storage == uuid.Nil {
			// The installation's own store deletes too (objectstore.Store).
			own, ok := s.Objects.(ObjectDeleter)
			if !ok {
				return errNoObjectStorage
			}
			in = own
		} else {
			if s.Storages == nil {
				return errStorageUnknown
			}
			st, err := s.Storages.Open(ctx, o.storage)
			if err != nil {
				return err
			}
			in = st
		}
		if err := in.Delete(ctx, o.key); err != nil {
			return err
		}
	}
	return nil
}

// organizations lists every organization.
func (s *Service) organizations(ctx context.Context) ([]uuid.UUID, error) {
	var orgs []uuid.UUID
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	return orgs, err
}

func purgeError(err error) error {
	return fmt.Errorf("purge (the database login must own the schema, as the migration user does): %w", err)
}
