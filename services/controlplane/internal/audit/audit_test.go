// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	. "github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestChain(t *testing.T) {
	db, owner := storetest.MigratedOwner(t)
	ctx := WithCorrelation(WithActor(t.Context(), Actor{Type: ActorUser, ID: "u1", Display: "alice"}), "req-1")
	org, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	ev := func(o uuid.UUID, action string) Event {
		return Event{Schema: AdminChange, Org: o, Outcome: Success, Data: Change("group", action, "g1", nil)}
	}
	// From the organization's own scope, from the system scope and from
	// another organization's scope: each lands in its own chain, and the
	// transaction's scope is restored.
	if err := db.InOrg(ctx, org.ID, func(tx pgx.Tx) error {
		if err := Append(ctx, tx, ev(org.ID, "create")); err != nil {
			return err
		}
		if err := Append(ctx, tx, ev(store.SystemOrgID, "create")); err != nil {
			return err
		}
		var scope string
		if err := tx.QueryRow(ctx, "SELECT current_setting('bastionos.org_id')").Scan(&scope); err != nil || scope != org.ID.String() {
			t.Errorf("scope after append: %q %v", scope, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.InSystem(ctx, func(tx pgx.Tx) error { return Append(ctx, tx, ev(org.ID, "update")) }); err != nil {
		t.Fatal(err)
	}
	if err := Write(ctx, db, ev(org.ID, "delete")); err != nil {
		t.Fatal(err)
	}
	if n, err := Verify(ctx, db, org.ID); err != nil || n != 3 {
		t.Fatalf("verify org: %d %v", n, err)
	}
	if n, err := Verify(ctx, db, store.SystemOrgID); err != nil || n != 2 { // organization creation, then the test event
		t.Fatalf("verify system: %d %v", n, err)
	}

	recs, next, err := List(ctx, db, org.ID, 0, 2)
	if err != nil || len(recs) != 2 || next != 2 || recs[0].Seq != 3 {
		t.Fatalf("list: %+v %d %v", recs, next, err)
	}
	var env Envelope
	if err := json.Unmarshal(recs[0].Envelope, &env); err != nil {
		t.Fatal(err)
	}
	if env.Actor.Display != "alice" || env.CorrelationID != "req-1" || env.Chain.Seq != 3 || env.Data["action"] != "delete" || env.Source != Source {
		t.Errorf("envelope: %+v", env)
	}
	if more, next, err := List(ctx, db, org.ID, next, 2); err != nil || len(more) != 1 || next != 0 || more[0].Seq != 1 {
		t.Errorf("page 2: %+v %d %v", more, next, err)
	}

	// Several events at once: consecutive, each with its own correlation
	// ID when it names one, the chain still whole; one of another
	// organization refuses the whole append.
	if err := db.InOrg(ctx, org.ID, func(tx pgx.Tx) error {
		a, b := ev(org.ID, "grant"), ev(org.ID, "revoke")
		b.CorrelationID = "req-2"
		return AppendAll(ctx, tx, []Event{a, b, ev(org.ID, "rename")})
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := Verify(ctx, db, org.ID); err != nil || n != 6 {
		t.Fatalf("verify after a grouped append: %d %v", n, err)
	}
	recs, _, err = List(ctx, db, org.ID, 0, 3)
	if err != nil || len(recs) != 3 {
		t.Fatalf("list: %+v %v", recs, err)
	}
	var got []string
	for _, r := range recs {
		var e Envelope
		if err := json.Unmarshal(r.Envelope, &e); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprint(e.Chain.Seq, e.Data["action"], e.CorrelationID))
	}
	if strings.Join(got, ",") != "6renamereq-1,5revokereq-2,4grantreq-1" {
		t.Errorf("grouped events: %v", got)
	}
	if err := db.InOrg(ctx, org.ID, func(tx pgx.Tx) error {
		return AppendAll(ctx, tx, []Event{ev(org.ID, "x"), ev(store.SystemOrgID, "x")})
	}); err == nil {
		t.Error("events of two organizations appended together")
	}

	// The application can neither change nor remove an event.
	for _, q := range []string{"UPDATE audit_events SET schema = schema", "DELETE FROM audit_events"} {
		if err := db.InOrg(ctx, org.ID, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err }); err == nil {
			t.Errorf("%s allowed", q)
		}
	}

	// Nor can the database owner, while the append-only trigger is there.
	if _, err := owner.Exec(ctx, "UPDATE audit_events SET schema = schema WHERE org_id = $1", org.ID); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Errorf("owner update: %v", err)
	}

	// Tampering (as a database owner who disables the trigger) is detected.
	allowUpdates(t, owner)
	tamper := func(q string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(ctx, db, org.ID); !errors.Is(err, ErrBroken) {
			t.Errorf("%s: %v", q, err)
		}
	}
	var raw []byte
	if err := owner.QueryRow(ctx, "SELECT envelope FROM audit_events WHERE org_id = $1 AND seq = 2", org.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	edited := []byte(string(raw[:len(raw)-1]) + " }")
	tamper("UPDATE audit_events SET envelope = $2 WHERE org_id = $1 AND seq = 2", org.ID, edited)
	tamper("UPDATE audit_events SET envelope = $2, hash = sha256($2) WHERE org_id = $1 AND seq = 2", org.ID, edited)
	// Restoring the exact bytes restores the chain.
	if _, err := owner.Exec(ctx, "UPDATE audit_events SET envelope = $2, hash = sha256($2) WHERE org_id = $1 AND seq = 2", org.ID, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(ctx, db, org.ID); err != nil {
		t.Fatalf("restored: %v", err)
	}
	tamper("DELETE FROM audit_events WHERE org_id = $1 AND seq = 2", org.ID)
}

func TestInvalidEvent(t *testing.T) {
	for _, ev := range []Event{
		{Schema: "audit.admin.change/v1", Org: store.SystemOrgID, Outcome: Success},
		{Schema: AdminChange, Outcome: Success},
		{Schema: AdminChange, Org: store.SystemOrgID, Outcome: "maybe"},
	} {
		if err := Append(context.Background(), nil, ev); err == nil {
			t.Errorf("%+v accepted", ev)
		}
	}
}
