// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	. "github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// allowUpdates disables the append-only trigger of audit_events (0088), as
// a database owner tampering with events would.
func allowUpdates(t *testing.T, owner *pgx.Conn) {
	t.Helper()
	if _, err := owner.Exec(t.Context(), "ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update"); err != nil {
		t.Fatal(err)
	}
}

// The schema and time columns are not hashed: an owner who edits them
// alone (to backdate recent events so retention purges them, or to move
// them out of a category) breaks verification, and retention purges
// nothing (pentest finding: backdated events purged as expired).
func TestTimeAndSchemaColumnsVerified(t *testing.T) {
	db, owner := storetest.MigratedOwner(t)
	ctx := t.Context()
	org, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv := newKey(t)
	keys := Keys{1: pub}
	anchors := memAnchors{}
	cp := NewCheckpointer(db, &keySigner{priv: priv}, anchors)
	for i := 0; i < 6; i++ { // 6 recent events, each checkpointed
		if err := Write(ctx, db, Event{Schema: AdminChange, Org: org.ID, Outcome: Success, Data: Change("user", "set_password", "victim", nil)}); err != nil {
			t.Fatal(err)
		}
		if _, err := cp.Pass(ctx); err != nil {
			t.Fatal(err)
		}
	}
	anchor, err := LoadAnchor(ctx, anchors, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyIntegrity(ctx, db, org.ID, keys, anchor); err != nil {
		t.Fatalf("untouched chain: %v", err)
	}
	r := NewRetention(db, staticKeys(keys), anchors)
	if plan, err := r.Purge(ctx, org.ID, time.Now().Add(-400*24*time.Hour), false); err != nil || plan.Due != 0 || plan.Purged != 0 {
		t.Fatalf("untouched chain, 400 days: %+v %v", plan, err)
	}

	allowUpdates(t, owner)
	for _, q := range []string{
		"UPDATE audit_events SET time = '2001-01-01' WHERE org_id = $1 AND seq <= 5",
		"UPDATE audit_events SET time = time + interval '1 millisecond' WHERE org_id = $1 AND seq = 3",
		"UPDATE audit_events SET schema = 'bastionos.audit.system.noise/v1' WHERE org_id = $1 AND seq <= 5",
		"UPDATE audit_events SET time = '2001-01-01', schema = 'bastionos.audit.system.noise/v1' WHERE org_id = $1 AND seq <= 5",
	} {
		if _, err := owner.Exec(ctx, q, org.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(ctx, db, org.ID); !errors.Is(err, ErrBroken) {
			t.Errorf("%s: Verify %v", q, err)
		}
		if _, err := VerifyIntegrity(ctx, db, org.ID, keys, anchor); !errors.Is(err, ErrBroken) {
			t.Errorf("%s: VerifyIntegrity %v", q, err)
		}
		plan, err := r.Purge(ctx, org.ID, time.Now().Add(-400*24*time.Hour), true)
		if !errors.Is(err, ErrBroken) || plan.Purged != 0 {
			t.Errorf("%s: purge %+v %v", q, plan, err)
		}
		var n int
		if err := owner.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE org_id = $1", org.ID).Scan(&n); err != nil || n != 6 {
			t.Fatalf("%s: %d events left (%v)", q, n, err)
		}
		// Restore the columns from the envelopes: the chain verifies again.
		if _, err := owner.Exec(ctx, `UPDATE audit_events SET
			time = (convert_from(envelope, 'UTF8')::jsonb->>'time')::timestamptz,
			schema = convert_from(envelope, 'UTF8')::jsonb->>'schema' WHERE org_id = $1`, org.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyIntegrity(ctx, db, org.ID, keys, anchor); err != nil {
			t.Fatalf("%s: restored: %v", q, err)
		}
	}
}
