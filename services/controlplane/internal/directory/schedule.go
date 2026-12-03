// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// tick is how often the scheduler looks for directories due.
const tick = time.Minute

// due returns the active directories of active organizations whose
// interval has passed since their last run. Organizations are read in the
// system scope, each organization's directories in its own.
func (s *Store) due(ctx context.Context) ([][2]uuid.UUID, error) {
	var orgs []uuid.UUID
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations WHERE status = 'active' ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		return nil, err
	}
	var out [][2]uuid.UUID
	for _, org := range orgs {
		err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id FROM directories
				WHERE org_id = $1 AND status = 'active' AND sync_interval_minutes > 0 AND bind_secret_ref IS NOT NULL
					AND (last_run_at IS NULL OR last_run_at + make_interval(mins => sync_interval_minutes) <= now())
				ORDER BY last_run_at NULLS FIRST, id`, org)
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
			for _, id := range ids {
				out = append(out, [2]uuid.UUID{org, id})
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Schedule runs the directories that are due, every minute, until ctx
// ends. Several control planes may run it: a directory's run takes a
// database lock, and a busy one is skipped.
func (s *Store) Schedule(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		list, err := s.due(ctx)
		if err != nil {
			if ctx.Err() == nil {
				s.log(ctx, "listing directories due failed", "error", err)
			}
			continue
		}
		for _, d := range list {
			if ctx.Err() != nil {
				return
			}
			run, err := s.Sync(ctx, d[0], d[1], Options{Trigger: TriggerSchedule})
			switch {
			case errors.Is(err, ErrBusy), errors.Is(err, ErrDisabled), errors.Is(err, ErrNotFound):
			case err != nil:
				s.log(ctx, "scheduled directory run failed", "directory", d[1].String(), "error", err)
			case run.Status != RunOK:
				s.log(ctx, "scheduled directory run did not succeed", "directory", d[1].String(), "error", run.Error)
			}
		}
	}
}
