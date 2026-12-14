// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// TestPurgeSessions covers ADR-0126: sessions that ended before the cut
// are deleted, except those a record still names; live sessions and those
// that ended after the cut are kept, and a dry run deletes nothing.
func TestPurgeSessions(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	login := func() uuid.UUID {
		t.Helper()
		_, p, err := f.svc.Login(ctx, "alice", alicePassword, client)
		if err != nil {
			t.Fatal(err)
		}
		return p.Session.ID
	}
	// Three sessions ended long ago: one logged out, two past their
	// lifetime, one of which an ad hoc run names.
	old := f.clock
	loggedOut, expired, named := login(), login(), login()
	if err := f.svc.Logout(ctx, Session{ID: loggedOut}); err != nil {
		t.Fatal(err)
	}
	err := f.db.InOrg(ctx, store.SystemOrgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO adhoc_runs (id, org_id, user_id, session_id, command, command_shown, created_at)
			VALUES ($1, $2, $3, $4, 'uptime', 'uptime', $5)`, uuid.New(), store.SystemOrgID, f.alice.ID, named, old)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// One session opened a year later is still alive at the cut.
	f.clock = old.Add(365 * 24 * time.Hour)
	live := login()
	cut := f.clock.Add(-time.Hour)

	dry, err := PurgeSessions(ctx, f.db, cut, false)
	if err != nil {
		t.Fatal(err)
	}
	if dry.Due != 3 || dry.Kept != 1 || dry.Purged != 0 {
		t.Fatalf("dry run: %+v", dry)
	}
	got, err := PurgeSessions(ctx, f.db, cut, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.Due != 3 || got.Kept != 1 || got.Purged != 2 {
		t.Fatalf("purge: %+v", got)
	}
	left := map[uuid.UUID]bool{}
	err = f.db.InSystem(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT id FROM sessions")
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		for _, id := range ids {
			left[id] = true
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if left[loggedOut] || left[expired] || !left[named] || !left[live] || len(left) != 2 {
		t.Errorf("sessions left: %v", left)
	}
	// Nothing more is due but the named one.
	again, err := PurgeSessions(ctx, f.db, cut, true)
	if err != nil || again.Due != 1 || again.Purged != 0 {
		t.Errorf("second purge: %+v %v", again, err)
	}
}
