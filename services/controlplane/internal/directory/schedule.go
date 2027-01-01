// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// tick is how often the scheduler looks for directories due.
const tick = time.Minute

// due returns the active directories of active organizations whose
// interval has passed since their last run. Organizations are read in the
// system scope, each organization's directories in its own.
func (s *Store) due(ctx context.Context) ([][2]uuid.UUID, error) {
	return s.directories(ctx, ` AND sync_interval_minutes > 0
		AND (last_run_at IS NULL OR last_run_at + make_interval(mins => sync_interval_minutes) <= now())`)
}

// directories returns the active directories of active organizations that
// can bind and match cond, a constant condition.
func (s *Store) directories(ctx context.Context, cond string) ([][2]uuid.UUID, error) {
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
				WHERE org_id = $1 AND status = 'active' AND bind_secret_ref IS NOT NULL`+cond+`
				ORDER BY last_run_at NULLS FIRST, id`, org) // #nosec G202 -- cond is a constant of this package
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
// ends, and checks the users who are connected meanwhile (Recheck).
// Several control planes may run it: a directory's run takes a database
// lock, and a busy one is skipped.
func (s *Store) Schedule(ctx context.Context) {
	t := time.NewTicker(tick)
	defer t.Stop()
	failing := map[uuid.UUID]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		started := time.Now()
		list, err := s.due(ctx)
		if err != nil {
			if ctx.Err() == nil {
				s.log(ctx, "listing directories due failed", "error", err)
			}
			s.Tasks.Done(ctx, tasks.DirectorySync, started, 0, err)
			continue
		}
		// The pass fails when a directory's run failed; each run keeps
		// its own error on the directory's page.
		ran, failed := 0, 0
		for _, d := range list {
			if ctx.Err() != nil {
				return
			}
			run, err := s.Sync(ctx, d[0], d[1], Options{Trigger: TriggerSchedule})
			switch {
			case errors.Is(err, ErrBusy), errors.Is(err, ErrDisabled), errors.Is(err, ErrNotFound):
			case err != nil:
				failed++
				s.log(ctx, "scheduled directory run failed", "directory", d[1].String(), "error", err)
			case run.Status != RunOK:
				failed++
				s.log(ctx, "scheduled directory run did not succeed", "directory", d[1].String(), "error", run.Error)
			default:
				ran++
			}
		}
		var passErr error
		if failed > 0 {
			passErr = fmt.Errorf("%d of %d directories due did not synchronize: see their runs", failed, len(list))
		}
		s.Tasks.Done(ctx, tasks.DirectorySync, started, ran, passErr)
		s.recheckAll(ctx, failing)
	}
}
