// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// ReasonGatewayLost ends a connection whose gateway stopped reporting it
// (ADR-0039): the gateway replica was lost, or could not reach the control
// plane for longer than its own loss limit and cut the session without
// being able to record it.
const ReasonGatewayLost = "gateway_lost"

// DefaultLostAfter is how long an open connection may go unreported before
// it is ended as lost: one minute more than the gateways' default
// control-plane loss limit, after which they cut their sessions anyway.
const DefaultLostAfter = 16 * time.Minute

// sweepTick is how often each control plane looks for lost connections.
const sweepTick = time.Minute

// SweepLost ends, as failed with ReasonGatewayLost, the open connections
// no gateway has reported for lostAfter: neither heartbeat, start nor
// authorization since. Several control planes may run it at once: each
// connection is locked, and one already locked is left to the other.
// It returns how many it ended.
func (s *Service) SweepLost(ctx context.Context, lostAfter time.Duration) (int, error) {
	var orgs []uuid.UUID
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM organizations ORDER BY id")
		if err != nil {
			return err
		}
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		return 0, err
	}
	ended := 0
	for _, org := range orgs {
		if ctx.Err() != nil {
			return ended, ctx.Err()
		}
		err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id, user_id, asset_id, account_id, protocol, status, expires_at, started_at
				FROM connections
				WHERE org_id = $1 AND status IN ('authorized', 'active')
					AND COALESCE(last_seen_at, started_at, authorized_at) < $2
				ORDER BY authorized_at LIMIT 500
				FOR UPDATE SKIP LOCKED`, org, s.now().Add(-lostAfter))
			if err != nil {
				return err
			}
			type lost struct {
				id uuid.UUID
				c  conn
			}
			found, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (lost, error) {
				var l lost
				err := r.Scan(&l.id, &l.c.user, &l.c.asset, &l.c.account, &l.c.protocol, &l.c.status, &l.c.expiresAt, &l.c.startedAt)
				return l, err
			})
			if err != nil {
				return err
			}
			for _, l := range found {
				if err := s.end(ctx, tx, org, l.id, l.c, StatusFailed, ReasonGatewayLost); err != nil {
					return err
				}
			}
			ended += len(found)
			return nil
		})
		if err != nil {
			return ended, err
		}
	}
	return ended, nil
}

// lostMargin is how much longer than the gateways' loss limit the control
// plane waits before it gives a connection up.
const lostMargin = time.Minute

// LostAfterWith returns how long a connection may go unreported given the
// installation's gateway loss limit in seconds (ADR-0047): never shorter
// than the gateways themselves wait, or a session a gateway still holds
// would be recorded as ended. A limit of 0 (the gateways never end a
// connection) returns 0: nothing is ended. nil leaves lostAfter.
func LostAfterWith(lostAfter time.Duration, limit *int) time.Duration {
	switch {
	case limit == nil:
		return lostAfter
	case *limit == 0:
		return 0
	}
	if min := time.Duration(*limit)*time.Second + lostMargin; min > lostAfter {
		return min
	}
	return lostAfter
}

// SweepLostEvery runs SweepLost every minute until ctx ends; log reports
// connections ended and failures. lostAfter 0 turns it off. With
// GatewayLossLimit set, the wait follows the installation setting
// (LostAfterWith).
func (s *Service) SweepLostEvery(ctx context.Context, lostAfter time.Duration, log func(ctx context.Context, msg string, args ...any)) {
	if lostAfter <= 0 {
		return
	}
	t := time.NewTicker(sweepTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		started := time.Now()
		after := lostAfter
		if s.GatewayLossLimit != nil {
			limit, err := s.GatewayLossLimit(ctx)
			if err != nil {
				// Not knowing how long the gateways wait, end nothing.
				log(ctx, "looking for lost connections skipped: the gateway loss limit is unknown", "error", err.Error())
				s.Tasks.Done(ctx, tasks.LostConnections, started, 0, err)
				continue
			}
			if after = LostAfterWith(lostAfter, limit); after <= 0 {
				continue
			}
		}
		n, err := s.SweepLost(ctx, after)
		s.Tasks.Done(ctx, tasks.LostConnections, started, n, err)
		if n > 0 {
			log(ctx, "connections no gateway reports any more were ended", "count", n, "reason", ReasonGatewayLost)
		}
		if err != nil && ctx.Err() == nil {
			log(ctx, "looking for lost connections failed", "error", err.Error())
		}
	}
}

// SweepRotationsEvery runs SweepRotations every minute until ctx ends;
// log reports rotations ended and failures.
func (s *Service) SweepRotationsEvery(ctx context.Context, log func(ctx context.Context, msg string, args ...any)) {
	t := time.NewTicker(sweepTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		started := time.Now()
		n, err := s.SweepRotations(ctx)
		s.Tasks.Done(ctx, tasks.UnreportedRotations, started, n, err)
		if n > 0 {
			log(ctx, "password rotations nobody reported were ended", "count", n)
		}
		if err != nil && ctx.Err() == nil {
			log(ctx, "looking for stale password rotations failed", "error", err.Error())
		}
		started = time.Now()
		n, err = s.SweepAccountScans(ctx)
		s.Tasks.Done(ctx, tasks.AccountScans, started, n, err)
		if n > 0 {
			log(ctx, "account scans nobody reported were ended", "count", n)
		}
		if err != nil && ctx.Err() == nil {
			log(ctx, "looking for stale account scans failed", "error", err.Error())
		}
	}
}
