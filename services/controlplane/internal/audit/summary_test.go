// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit_test

import (
	"testing"
	"time"

	. "github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestSummarize(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	org, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := WithActor(ctx, Actor{Type: ActorUser, ID: "u-alice", Display: "alice"})
	bob := WithActor(ctx, Actor{Type: ActorUser, ID: "u-bob", Display: "bob"})
	for _, e := range []struct {
		alice   bool
		schema  string
		outcome string
		data    map[string]any
	}{
		{true, "bastionos.audit.session.started/v1", Success, nil},
		{true, "bastionos.audit.session.started/v1", Success, nil},
		{false, "bastionos.audit.session.started/v1", Success, nil},
		{false, "bastionos.audit.session.command/v1", Success, nil},
		{false, "bastionos.audit.session.command/v1", Failure, nil},
		// One file operation, reported when it starts and when it ends: counted once.
		{true, "bastionos.audit.transfer.file/v1", Success, map[string]any{"transfer_id": "t-1", "outcome": "started"}},
		{true, "bastionos.audit.transfer.file/v1", Success, map[string]any{"transfer_id": "t-1", "outcome": "ok"}},
		{true, "bastionos.audit.access.decision/v1", Failure, nil},
		{true, LoginFailed, Failure, nil},
		{true, AdminChange, Success, nil},
	} {
		c := bob
		if e.alice {
			c = alice
		}
		if err := Write(c, db, Event{Schema: e.schema, Org: org.ID, Outcome: e.outcome, Data: e.data}); err != nil {
			t.Fatal(err)
		}
	}
	loc, _ := time.LoadLocation("Europe/Zurich")
	s, err := Summarize(ctx, db, org.ID, 7, loc, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Days) != 7 {
		t.Fatalf("days: %d", len(s.Days))
	}
	want := SummaryCounts{Sessions: 3, Commands: 2, CommandsRefused: 1, Transfers: 1, AccessDenied: 1, LoginsFailed: 1, AdminChanges: 1}
	got := s.Totals
	got.Events = 0
	if got != want || s.Totals.Events < 10 || s.Days[6].Sessions != 3 {
		t.Errorf("totals %+v, today %+v", s.Totals, s.Days[6])
	}
	if len(s.Top) != 2 || s.Top[0] != (ActorCount{ID: "u-alice", Display: "alice", Sessions: 2}) ||
		s.Top[1] != (ActorCount{ID: "u-bob", Display: "bob", Sessions: 1, Refused: 1}) {
		t.Errorf("top: %+v", s.Top)
	}
}
