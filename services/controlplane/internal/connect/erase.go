// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Erasing the history of a deleted asset (ADR-0164): its connections with
// their recordings, searchable text, commands, file transfers, reviews,
// shares and live views. The administrator asks for it when deleting the
// asset; the control plane does it here, in the background, objects
// first. What the audit chain says stays.

// HistoryErased is audited when the history of a deleted asset is gone.
const HistoryErased = "bastionos.audit.admin.asset_history.erased/v1"

const (
	// eraseBatch is how many connections are erased per transaction.
	eraseBatch = 50
	// eraseTick is how often erasures left undone are looked for.
	eraseTick = time.Minute
	// eraseRetry is how long an erasure the bucket refused waits.
	eraseRetry = time.Hour
)

// errNoObjectStorage: recordings are stored but the control plane reaches
// no bucket.
var errNoObjectStorage = errors.New("erasing recordings needs their object storage (BASTION_S3_*)")

// KickErasure asks for the erasures to be looked for now.
func (s *Service) KickErasure() {
	select {
	case s.eraseKick <- struct{}{}:
	default:
	}
}

// EraseHistoryEvery runs EraseHistory every minute, and at once when an
// asset is deleted with its history, until ctx ends.
func (s *Service) EraseHistoryEvery(ctx context.Context, log *slog.Logger) {
	t := time.NewTicker(eraseTick)
	defer t.Stop()
	for {
		started := time.Now()
		n, err := s.EraseHistory(ctx)
		s.Tasks.Done(ctx, tasks.HistoryErasure, started, n, err)
		if n > 0 {
			log.InfoContext(ctx, "history of deleted assets erased", "sessions", n)
		}
		if err != nil && ctx.Err() == nil {
			log.WarnContext(ctx, "erasing the history of deleted assets failed, it will be tried again", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.eraseKick:
		}
	}
}

// EraseHistory erases the history of every deleted asset whose erasure
// was asked and is due. It returns how many connections went. What fails
// is tried again an hour later; several control planes may run it at once.
func (s *Service) EraseHistory(ctx context.Context) (int, error) {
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
		var assets []uuid.UUID
		if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id FROM deleted_assets WHERE org_id = $1 AND history = 'erasing'
				AND (retry_at IS NULL OR retry_at <= $2) ORDER BY deleted_at`, org, s.now())
			if err != nil {
				return err
			}
			assets, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
			return err
		}); err != nil {
			return total, errors.Join(append(errs, err)...)
		}
		for _, asset := range assets {
			n, err := s.eraseAsset(ctx, org, asset)
			total += n
			if ctx.Err() != nil {
				return total, ctx.Err()
			}
			if err == nil {
				continue
			}
			errs = append(errs, fmt.Errorf("deleted asset %s: %w", asset, err))
			if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, "UPDATE deleted_assets SET retry_at = $3 WHERE org_id = $1 AND id = $2", org, asset, s.now().Add(eraseRetry))
				return err
			}); err != nil {
				return total, errors.Join(append(errs, err)...)
			}
		}
	}
	return total, errors.Join(errs...)
}

// eraseAsset erases the history of one deleted asset, connection by
// connection. A connection with a recording the bucket refuses to delete
// is kept whole, and the others still go.
func (s *Service) eraseAsset(ctx context.Context, org, asset uuid.UUID) (int, error) {
	total := 0
	refused := []uuid.UUID{} // never nil: NOT (id = ANY(NULL)) matches nothing
	var refusal error
	for {
		var batch []uuid.UUID
		keys := map[uuid.UUID][]object{}
		if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id FROM connections WHERE org_id = $1 AND asset_id = $2
				AND status IN ('closed', 'failed') AND NOT (id = ANY($3)) ORDER BY id LIMIT $4`, org, asset, refused, eraseBatch)
			if err != nil {
				return err
			}
			if batch, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID]); err != nil {
				return err
			}
			keys, err = storedKeys(ctx, tx, org, batch)
			return err
		}); err != nil {
			return total, err
		}
		if len(batch) == 0 {
			break
		}
		// Objects first, outside any transaction: after a crash the next
		// pass deletes them again, which succeeds.
		ready := make([]uuid.UUID, 0, len(batch))
		for _, id := range batch {
			if err := s.deleteObjects(ctx, keys[id]); err != nil {
				if ctx.Err() != nil {
					return total, ctx.Err()
				}
				refused, refusal = append(refused, id), err
				continue
			}
			ready = append(ready, id)
		}
		if len(ready) == 0 {
			continue
		}
		var gone int64
		if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			// Locked, a connection takes no other recording. One reported,
			// or moved to another storage, since its objects were listed
			// waits for the next round.
			if _, err := tx.Exec(ctx, "SELECT 1 FROM connections WHERE org_id = $1 AND id = ANY($2) ORDER BY id FOR UPDATE", org, ready); err != nil {
				return err
			}
			now, err := storedKeys(ctx, tx, org, ready)
			if err != nil {
				return err
			}
			erase := slices.DeleteFunc(slices.Clone(ready), func(id uuid.UUID) bool { return !slices.Equal(now[id], keys[id]) })
			return tx.QueryRow(ctx, "SELECT bastionos_erase_connections($1, $2, $3)", org, asset, erase).Scan(&gone)
		}); err != nil {
			return total, err
		}
		total += int(gone)
	}
	if refusal != nil {
		return total, fmt.Errorf("%d sessions kept, their recordings could not be deleted: %w", len(refused), refusal)
	}
	return total, s.finishErasure(ctx, org, asset)
}

// object is a recording's object and the storage that holds it.
type object struct {
	key     string
	storage uuid.UUID // uuid.Nil: the installation's own
}

// storedKeys lists the recording objects of connections, the copies a move
// left behind (ADR-0166) included. A purged one counts: a bucket with
// versioning still holds it.
func storedKeys(ctx context.Context, tx pgx.Tx, org uuid.UUID, connections []uuid.UUID) (map[uuid.UUID][]object, error) {
	rows, err := tx.Query(ctx, `SELECT r.connection_id, r.object_key, coalesce(p.place, $3) FROM recordings r
		CROSS JOIN LATERAL (SELECT r.storage_id AS place, 0 AS n UNION ALL SELECT r.copy_left_in, 1 WHERE r.copy_left) p
		WHERE r.org_id = $1 AND r.connection_id = ANY($2) AND r.status IN ('stored', 'purged')
		ORDER BY r.connection_id, r.channel, p.n`, org, connections, uuid.Nil)
	if err != nil {
		return nil, err
	}
	out := map[uuid.UUID][]object{}
	var id uuid.UUID
	var o object
	_, err = pgx.ForEachRow(rows, []any{&id, &o.key, &o.storage}, func() error {
		out[id] = append(out[id], o)
		return nil
	})
	return out, err
}

func (s *Service) deleteObjects(ctx context.Context, objects []object) error {
	for _, o := range objects {
		in := s.Objects
		if o.storage != uuid.Nil {
			if s.Storages == nil {
				return errStorageUnknown
			}
			var err error
			if in, err = s.Storages.Open(ctx, o.storage); err != nil {
				return err
			}
		}
		if in == nil {
			return errNoObjectStorage
		}
		if err := in.Erase(ctx, o.key); err != nil {
			return err
		}
	}
	return nil
}

// finishErasure ends the erasure and audits it, in the name of who asked.
func (s *Service) finishErasure(ctx context.Context, org, asset uuid.UUID) error {
	return s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var done bool
		if err := tx.QueryRow(ctx, "SELECT bastionos_finish_erasure($1, $2)", org, asset).Scan(&done); err != nil || !done {
			return err
		}
		var name string
		var by []byte
		var connections, recordings, commands, transfers int64
		if err := tx.QueryRow(ctx, `SELECT name, deleted_by, erased_connections, erased_recordings, erased_commands, erased_transfers
			FROM deleted_assets WHERE org_id = $1 AND id = $2`, org, asset).
			Scan(&name, &by, &connections, &recordings, &commands, &transfers); err != nil {
			return err
		}
		var actor audit.Actor
		if err := json.Unmarshal(by, &actor); err != nil {
			return err
		}
		if actor.Type == "" {
			actor = audit.ActorFrom(ctx)
		}
		return audit.Append(ctx, tx, audit.Event{
			Schema: HistoryErased, Org: org, Outcome: audit.Success, Actor: &actor,
			Target: map[string]string{"asset_id": asset.String()},
			Data: map[string]any{"name": name, "connections": connections, "recordings": recordings,
				"commands": commands, "file_transfers": transfers},
		})
	})
}

// lateRecording settles a recording reported for a connection whose
// history was erased while its gateway still had the recording to upload.
// The object goes too, and the gateway is told all is well so that it
// drops its own copy. It reports false for any other connection.
func (s *Service) lateRecording(ctx context.Context, org, id uuid.UUID, channel int, storage uuid.UUID) (bool, error) {
	var erased bool
	if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM erased_connections WHERE org_id = $1 AND id = $2)", org, id).Scan(&erased)
	}); err != nil || !erased {
		return false, err
	}
	return true, s.deleteObjects(ctx, []object{{RecordingObjectKey(org, id, channel), storage}})
}
