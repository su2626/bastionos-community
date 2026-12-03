// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit_test

import (
	"encoding/json"
	"testing"
	"time"

	. "github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestSearch(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	org, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	alice := WithActor(ctx, Actor{Type: ActorUser, ID: "u-alice", Display: "alice"})
	bob := WithActor(ctx, Actor{Type: ActorUser, ID: "u-bob", Display: "bob"})
	events := []struct {
		actor   bool // alice when true
		schema  string
		outcome string
	}{
		{true, LoginSucceeded, Success},
		{false, LoginFailed, Failure},
		{true, AdminChange, Success},
		{false, "bastionos.audit.session.started/v1", Success},
		{false, "bastionos.audit.session.command/v1", Success},
		{true, "bastionos.audit.session.terminated/v1", Success},
		{true, "bastionos.audit.transfer.file/v1", Failure},
	}
	var mark time.Time
	for i, e := range events {
		c := bob
		if e.actor {
			c = alice
		}
		if i == 4 {
			time.Sleep(5 * time.Millisecond)
			mark = time.Now()
			time.Sleep(5 * time.Millisecond)
		}
		if err := Write(c, db, Event{Schema: e.schema, Org: org.ID, Outcome: e.outcome, Data: map[string]any{"n": i}}); err != nil {
			t.Fatal(err)
		}
	}
	search := func(f Filter, limit int) ([]int, int64) {
		t.Helper()
		recs, next, err := Search(ctx, db, org.ID, f, 0, limit)
		if err != nil {
			t.Fatal(err)
		}
		var out []int
		for _, r := range recs {
			var env struct {
				Data struct{ N int } `json:"data"`
			}
			if err := json.Unmarshal(r.Envelope, &env); err != nil {
				t.Fatal(err)
			}
			out = append(out, env.Data.N)
		}
		return out, next
	}
	eq := func(name string, got []int, want ...int) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: %v, want %v", name, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: %v, want %v", name, got, want)
			}
		}
	}
	all, _ := search(Filter{}, 50)
	eq("all", all, 6, 5, 4, 3, 2, 1, 0)
	got, _ := search(Filter{Category: "auth"}, 50)
	eq("auth", got, 1, 0)
	got, _ = search(Filter{Category: "session"}, 50)
	eq("session", got, 5, 3)
	got, _ = search(Filter{Category: "command"}, 50)
	eq("command", got, 4)
	got, _ = search(Filter{Outcome: Failure}, 50)
	eq("failures", got, 6, 1)
	got, _ = search(Filter{ActorID: "u-alice"}, 50)
	eq("alice", got, 6, 5, 2, 0)
	got, _ = search(Filter{ActorID: "u-alice", Category: "auth", Outcome: Success}, 50)
	eq("alice's logins", got, 0)
	got, _ = search(Filter{From: mark}, 50)
	eq("from", got, 6, 5, 4)
	got, _ = search(Filter{Until: mark}, 50)
	eq("until", got, 3, 2, 1, 0)
	got, _ = search(Filter{ActorID: "nobody"}, 50)
	eq("nobody", got)

	// Pages follow the filter.
	got, next := search(Filter{ActorID: "u-alice"}, 2)
	eq("page 1", got, 6, 5)
	recs, next2, err := Search(ctx, db, org.ID, Filter{ActorID: "u-alice"}, next, 2)
	if err != nil || len(recs) != 2 || next2 != 0 {
		t.Fatalf("page 2: %d %d %v", len(recs), next2, err)
	}
	if _, _, err := Search(ctx, db, org.ID, Filter{Category: "nope"}, 0, 10); err == nil {
		t.Fatal("unknown category accepted")
	}
	if !ValidCategory("transfer") || ValidCategory("nope") {
		t.Fatal("ValidCategory")
	}
}
