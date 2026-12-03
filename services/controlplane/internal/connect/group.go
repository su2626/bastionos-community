// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
)

// maxGroupedReports bounds the reports recorded in one transaction.
const maxGroupedReports = 64

// commandReport is one gateway report of commands (AddCommands).
type commandReport struct {
	org, conn uuid.UUID
	gateway   string
	cs        []Command
}

// commandGroup records the command reports of an organization that
// arrive together in one transaction. Each command's audit event is
// appended to the organization's hash chain under a lock held until
// commit (ADR-0021), so reports recorded one transaction each wait for
// one another's commit: with many sessions typing at once, that wait is
// most of what a user sees (docs/quality/PERFORMANCE-BASELINE.md).
//
// While one transaction of an organization runs, the reports that arrive
// queue; the next transaction takes them all (up to maxGroupedReports).
// A report alone is recorded at once, as before. Nothing about the chain
// changes: the events get the same consecutive numbers and hashes, and a
// report's caller returns only once its commands and events are
// committed. A report that is refused (a connection in another state, a
// gateway that does not hold it) is rolled back to its savepoint and
// refused alone; a failure of the transaction itself (an event that
// cannot be appended, the commit) fails every report in it, which the
// gateways treat as any recording failure (fail closed, ADR-0025).
//
// Rows are locked in one order in every transaction: the connections,
// sorted by ID, then the audit chain once every report has inserted its
// rows. A transaction elsewhere that locks a connection then appends an
// event takes them in the same order, and one that locks several
// connections (a panic freeze ending sessions) locks them by ID too, so
// grouping adds no deadlock.
type commandGroup struct {
	mu     sync.Mutex
	queues map[uuid.UUID]*reportQueue
}

type reportQueue struct{ pending []*queuedReport }

type queuedReport struct {
	ctx  context.Context
	r    commandReport
	done chan error
}

// do records r, alone or with the reports of its organization queued
// meanwhile, and returns its outcome once committed or failed.
func (g *commandGroup) do(ctx context.Context, s *Service, r commandReport) error {
	q := &queuedReport{ctx: ctx, r: r, done: make(chan error, 1)}
	g.mu.Lock()
	if g.queues == nil {
		g.queues = map[uuid.UUID]*reportQueue{}
	}
	queue, running := g.queues[r.org]
	if !running {
		queue = &reportQueue{}
		g.queues[r.org] = queue
	}
	queue.pending = append(queue.pending, q)
	g.mu.Unlock()
	if !running {
		// The first report of an idle organization starts its drain; the
		// reports queued meanwhile join the next transaction.
		go g.drain(s, r.org, queue)
	}
	return <-q.done
}

// drain records the queue of org, one transaction at a time, until no
// report is waiting.
func (g *commandGroup) drain(s *Service, org uuid.UUID, queue *reportQueue) {
	for {
		g.mu.Lock()
		n := min(len(queue.pending), maxGroupedReports)
		if n == 0 {
			delete(g.queues, org)
			g.mu.Unlock()
			return
		}
		batch := slices.Clone(queue.pending[:n])
		queue.pending = slices.Delete(queue.pending, 0, n)
		g.mu.Unlock()
		results := s.recordReports(org, batch)
		for i, q := range batch {
			q.done <- results[i]
		}
	}
}

// recordReports records batch in one transaction and returns each
// report's outcome.
func (s *Service) recordReports(org uuid.UUID, batch []*queuedReport) (results []error) {
	results = make([]error, len(batch))
	order := make([]int, len(batch))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return slices.Compare(batch[a].r.conn[:], batch[b].r.conn[:])
	})
	defer func() {
		// A panic fails the reports of the transaction, not the process:
		// the transaction is rolled back by store.
		if p := recover(); p != nil {
			for i := range results {
				results[i] = fmt.Errorf("recording commands: %v", p)
			}
		}
	}()
	// The transaction outlives each caller's cancellation: a report is
	// either committed with the others or failed with them.
	txCtx := context.WithoutCancel(batch[0].ctx)
	err := s.db.InOrg(txCtx, org, func(tx pgx.Tx) error {
		events := make([][]audit.Event, len(batch))
		single := len(batch) == 1
		for _, i := range order {
			ctx := context.WithoutCancel(batch[i].ctx)
			if single {
				evs, err := s.recordCommands(ctx, tx, batch[i].r)
				if err != nil {
					return err
				}
				events[i] = evs
				continue
			}
			if _, err := tx.Exec(ctx, "SAVEPOINT report"); err != nil {
				return err
			}
			evs, err := s.recordCommands(ctx, tx, batch[i].r)
			if err != nil {
				results[i] = err
				if _, err := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT report"); err != nil {
					return err
				}
				continue
			}
			// Not released: the next report's savepoint of the same name
			// is the one a refusal rolls back to.
			events[i] = evs
		}
		// The chain, last, in the order the reports arrived: one turn of
		// its lock for the whole transaction. Each event keeps the
		// correlation ID of its own report.
		var all []audit.Event
		for i := range batch {
			correlation := audit.CorrelationFrom(batch[i].ctx)
			for _, ev := range events[i] {
				ev.CorrelationID = correlation
				all = append(all, ev)
			}
		}
		return audit.AppendAll(txCtx, tx, all)
	})
	if err != nil {
		for i := range results {
			results[i] = err
		}
	}
	return results
}
