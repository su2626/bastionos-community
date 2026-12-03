// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	. "github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

type staticKeys Keys

func (k staticKeys) PublicKeys(context.Context) (map[int]ed25519.PublicKey, error) { return k, nil }

// TestRetention covers EP-AUD-05 (ADR-0063): a purge removes a prefix of
// the chain up to a signed checkpoint, holds before events a destination
// has not received, and records itself; verification then starts from
// the first event kept, and removing more than retention did shows.
func TestRetention(t *testing.T) {
	db, owner := storetest.MigratedOwner(t)
	ctx := t.Context()
	org, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now().Add(-500 * 24 * time.Hour)
	t.Cleanup(SetClock(func() time.Time { return clock }))
	write := func(n int) {
		t.Helper()
		for range n {
			if err := Write(ctx, db, Event{Schema: AdminChange, Org: org.ID, Outcome: Success, Data: Change("group", "create", "g", nil)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	pub, priv := newKey(t)
	keys := Keys{1: pub}
	anchors := memAnchors{}
	cp := NewCheckpointer(db, &keySigner{priv: priv}, anchors)
	sign := func() {
		t.Helper()
		if _, err := cp.Pass(ctx); err != nil {
			t.Fatal(err)
		}
	}
	write(3) // 1-3, signed at 3
	sign()
	write(2) // 4-5, signed at 5
	sign()
	clock = time.Now()
	write(2) // 6-7, recent, signed at 7
	sign()

	r := NewRetention(db, staticKeys(keys), anchors)
	before := time.Now().Add(-400 * 24 * time.Hour)
	if _, err := NewRetention(db, nil, nil).Purge(ctx, org.ID, before, false); err == nil {
		t.Fatal("retention without checkpoint keys")
	}
	plan, err := r.Purge(ctx, org.ID, before, false)
	if err != nil || plan.First != 1 || plan.Head != 7 || plan.Due != 5 || plan.Cut != 5 || plan.Purged != 4 || plan.HeldBy != "" {
		t.Fatalf("dry run: %+v %v", plan, err)
	}
	if n, err := Verify(ctx, db, org.ID); err != nil || n != 7 {
		t.Fatalf("the dry run purged: %d %v", n, err)
	}

	// A disabled destination that has events 1-2 holds the cut at 3.
	dest := uuid.New()
	if _, err := owner.Exec(ctx, `INSERT INTO audit_destinations (id, name, kind, endpoint, status, start_at)
		VALUES ($1, 'siem', 'syslog', 'tls://siem.example:6514', 'disabled', 'epoch')`, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, "INSERT INTO audit_export_cursors (destination_id, source_org, seq) VALUES ($1, $2, 2)", dest, org.ID); err != nil {
		t.Fatal(err)
	}
	plan, err = r.Purge(ctx, org.ID, before, true)
	if err != nil || plan.Cut != 3 || plan.Purged != 2 || plan.HeldBy != "siem" {
		t.Fatalf("held by the destination: %+v %v", plan, err)
	}
	anchor, err := LoadAnchor(ctx, anchors, org.ID)
	if err != nil || anchor.Retained != 3 {
		t.Fatalf("retention mark: %+v %v", anchor, err)
	}
	in, err := VerifyIntegrity(ctx, db, org.ID, keys, anchor)
	if err != nil || in.First != 3 || in.Events != 6 || in.Checkpoints != 3 {
		t.Fatalf("after the purge: %+v %v", in, err)
	}
	if _, err := Verify(ctx, db, org.ID); !errors.Is(err, ErrBroken) {
		t.Fatalf("the chain alone, without keys: %v", err)
	}
	recs, _, err := List(ctx, db, org.ID, 0, 1)
	if err != nil || len(recs) != 1 || recs[0].Seq != 8 {
		t.Fatalf("purge event: %+v %v", recs, err)
	}
	if !contains(string(recs[0].Envelope), RetentionPurged, `"first_kept":3`, `"purged":2`) {
		t.Fatalf("purge event: %s", recs[0].Envelope)
	}

	// Once the destination has them, the cut goes on to 5.
	if _, err := owner.Exec(ctx, "UPDATE audit_export_cursors SET seq = 8 WHERE destination_id = $1", dest); err != nil {
		t.Fatal(err)
	}
	plan, err = r.Purge(ctx, org.ID, before, true)
	if err != nil || plan.First != 3 || plan.Cut != 5 || plan.Purged != 2 || plan.HeldBy != "" {
		t.Fatalf("second purge: %+v %v", plan, err)
	}
	anchor, _ = LoadAnchor(ctx, anchors, org.ID)
	if in, err := VerifyIntegrity(ctx, db, org.ID, keys, anchor); err != nil || in.First != 5 || in.Checkpoints != 2 {
		t.Fatalf("after the second purge: %+v %v", in, err)
	}
	// Nothing older is left: a third purge removes nothing.
	if plan, err := r.Purge(ctx, org.ID, before, true); err != nil || plan.Purged != 0 || plan.Cut != 5 {
		t.Fatalf("third purge: %+v %v", plan, err)
	}

	// Removing more than retention did shows: event 5 and its checkpoint
	// gone, the chain starts at an unsigned event; 5 and 6 gone, at a
	// signed one past the mark.
	if _, err := owner.Exec(ctx, "DELETE FROM audit_checkpoints WHERE org_id = $1 AND seq = 5", org.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, "DELETE FROM audit_events WHERE org_id = $1 AND seq = 5", org.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyIntegrity(ctx, db, org.ID, keys, nil); !errors.Is(err, ErrBroken) {
		t.Fatalf("first event unsigned: %v", err)
	}
	if _, err := r.Purge(ctx, org.ID, time.Now(), true); !errors.Is(err, ErrBroken) {
		t.Fatalf("purge of a broken chain: %v", err)
	}
	if _, err := owner.Exec(ctx, "DELETE FROM audit_events WHERE org_id = $1 AND seq = 6", org.ID); err != nil {
		t.Fatal(err)
	}
	if in, err := VerifyIntegrity(ctx, db, org.ID, keys, nil); err != nil || in.First != 7 {
		t.Fatalf("offline, a cut at a signed event: %+v %v", in, err)
	}
	if _, err := VerifyIntegrity(ctx, db, org.ID, keys, anchor); !errors.Is(err, ErrBroken) {
		t.Fatalf("past the retention mark: %v", err)
	}
}

func contains(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}

type hookSigner struct {
	keySigner
	before func(msg []byte)
}

func (s *hookSigner) Sign(ctx context.Context, msg []byte) ([]byte, int, error) {
	s.before(msg)
	return s.keySigner.Sign(ctx, msg)
}

// TestCheckpointOfPurgedEvent: a checkpoint signed while a purge removes
// its event is not stored (it would break the chain's verification).
func TestCheckpointOfPurgedEvent(t *testing.T) {
	db, owner := storetest.MigratedOwner(t)
	ctx := t.Context()
	org, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := Write(ctx, db, Event{Schema: AdminChange, Org: org.ID, Outcome: Success, Data: Change("group", "create", "g", nil)}); err != nil {
			t.Fatal(err)
		}
	}
	_, priv := newKey(t)
	signer := &hookSigner{keySigner: keySigner{priv: priv}}
	signer.before = func(msg []byte) { // as a purge would, between reading the head and storing its checkpoint
		if !strings.Contains(string(msg), org.ID.String()) {
			return
		}
		if _, err := owner.Exec(ctx, "DELETE FROM audit_events WHERE org_id = $1", org.ID); err != nil {
			t.Error(err)
		}
	}
	anchors := memAnchors{}
	if _, err := NewCheckpointer(db, signer, anchors).Pass(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM audit_checkpoints WHERE org_id = $1", org.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 || anchors[org.ID].Seq != 0 {
		t.Fatalf("checkpoint of a removed event: %d stored, anchor %+v", n, anchors[org.ID])
	}
}
