// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package audit_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	. "github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

type keySigner struct {
	priv ed25519.PrivateKey
	n    int
}

func (s *keySigner) Sign(_ context.Context, msg []byte) ([]byte, int, error) {
	s.n++
	return ed25519.Sign(s.priv, msg), 1, nil
}

// memAnchors keeps anchors in memory, in place of OpenBao KV.
type memAnchors map[uuid.UUID]Anchor

func (m memAnchors) Get(_ context.Context, org uuid.UUID) (int64, []byte, bool, error) {
	a := m[org]
	return a.Seq, a.Hash, a.Seq > 0, nil
}

func (m memAnchors) Put(_ context.Context, org uuid.UUID, seq int64, hash []byte) error {
	a := m[org]
	a.Seq, a.Hash = seq, hash
	m[org] = a
	return nil
}

func (m memAnchors) Retained(_ context.Context, org uuid.UUID) (int64, error) {
	return m[org].Retained, nil
}

func (m memAnchors) Retain(_ context.Context, org uuid.UUID, first int64) error {
	a := m[org]
	a.Retained = max(a.Retained, first)
	m[org] = a
	return nil
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// TestCheckpoints covers EP-AUD-04 (ADR-0054): heads are signed, a rewrite
// or a truncation after a checkpoint is detected, forged checkpoints are
// refused, and removed checkpoints show as stale signing.
func TestCheckpoints(t *testing.T) {
	db, owner := storetest.MigratedOwner(t)
	ctx := t.Context()
	org, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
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
	signer := &keySigner{priv: priv}
	clock := time.Now()
	anchors := memAnchors{}
	cp := NewCheckpointer(db, signer, anchors)
	SetNow(cp, func() time.Time { return clock })

	write(3)
	if n, err := cp.Pass(ctx); err != nil || n != 2 { // acme and the system organization
		t.Fatalf("first pass: %d %v", n, err)
	}
	if n, err := cp.Pass(ctx); err != nil || n != 0 {
		t.Fatalf("nothing new: %d %v", n, err)
	}
	in, err := VerifyIntegrity(ctx, db, org.ID, keys, nil)
	if err != nil || in.Events != 3 || in.Checkpoints != 1 || in.LastCheckpoint.Seq != 3 || in.Unsigned != 0 {
		t.Fatalf("after signing: %+v %v", in, err)
	}
	if s := in.Status(clock, DefaultCheckpointEvery); s != IntegrityOK {
		t.Fatalf("status %s", s)
	}

	// New events wait for the next pass; unsigned too long, they are stale.
	write(2)
	in, err = VerifyIntegrity(ctx, db, org.ID, keys, nil)
	if err != nil || in.Unsigned != 2 || in.UnsignedSince == nil {
		t.Fatalf("unsigned: %+v %v", in, err)
	}
	if s := in.Status(time.Now().Add(10*time.Minute), DefaultCheckpointEvery); s != IntegrityStale {
		t.Fatalf("status %s, want stale", s)
	}
	if n, _ := cp.Pass(ctx); n != 1 {
		t.Fatalf("second pass signed %d", n)
	}
	// Without new events, the head is signed again after the heartbeat.
	clock = clock.Add(Heartbeat + time.Second)
	if n, _ := cp.Pass(ctx); n != 2 {
		t.Fatalf("heartbeat signed %d", n)
	}
	in, err = VerifyIntegrity(ctx, db, org.ID, keys, nil)
	if err != nil || in.Checkpoints != 3 || in.Unsigned != 0 || !in.LastCheckpoint.SignedAt.Equal(clock.UTC().Truncate(time.Microsecond)) {
		t.Fatalf("after the heartbeat: %+v %v", in, err)
	}

	// Another key does not verify.
	other, _ := newKey(t)
	if _, err := VerifyIntegrity(ctx, db, org.ID, Keys{1: other}, nil); !errors.Is(err, ErrBroken) {
		t.Fatalf("other key: %v", err)
	}

	broken := func(what string) {
		t.Helper()
		if _, err := VerifyIntegrity(ctx, db, org.ID, keys, nil); !errors.Is(err, ErrBroken) {
			t.Fatalf("%s not detected: %v", what, err)
		}
	}
	// The last event rewritten with a consistent hash: the chain alone
	// verifies, its checkpoint does not. (An owner who disables the
	// append-only trigger first, as an attacker would.)
	allowUpdates(t, owner)
	var raw []byte
	if err := owner.QueryRow(ctx, "SELECT envelope FROM audit_events WHERE org_id = $1 AND seq = 5", org.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	edited := []byte(string(raw[:len(raw)-1]) + " }")
	if _, err := owner.Exec(ctx, "UPDATE audit_events SET envelope = $2, hash = sha256($2) WHERE org_id = $1 AND seq = 5", org.ID, edited); err != nil {
		t.Fatal(err)
	}
	if n, err := Verify(ctx, db, org.ID); err != nil || n != 5 {
		t.Fatalf("the chain alone: %d %v", n, err)
	}
	broken("rewritten event")
	if _, err := owner.Exec(ctx, "UPDATE audit_events SET envelope = $2, hash = sha256($2) WHERE org_id = $1 AND seq = 5", org.ID, raw); err != nil {
		t.Fatal(err)
	}
	// A forged checkpoint.
	if _, err := owner.Exec(ctx, `INSERT INTO audit_checkpoints (org_id, seq, hash, signed_at, key_version, signature)
		SELECT org_id, seq, hash, now(), 1, $2 FROM audit_events WHERE org_id = $1 AND seq = 4`, org.ID, make([]byte, 64)); err != nil {
		t.Fatal(err)
	}
	broken("forged checkpoint")
	if _, err := owner.Exec(ctx, "DELETE FROM audit_checkpoints WHERE org_id = $1 AND seq = 4", org.ID); err != nil {
		t.Fatal(err)
	}
	// Truncation after a checkpoint.
	if _, err := owner.Exec(ctx, "DELETE FROM audit_events WHERE org_id = $1 AND seq = 5", org.ID); err != nil {
		t.Fatal(err)
	}
	broken("truncated chain")
	// Truncated together with its checkpoints: seen as stale signing.
	if _, err := owner.Exec(ctx, "DELETE FROM audit_checkpoints WHERE org_id = $1 AND seq = 5", org.ID); err != nil {
		t.Fatal(err)
	}
	in, err = VerifyIntegrity(ctx, db, org.ID, keys, nil)
	if err != nil || in.Events != 4 || in.LastCheckpoint.Seq != 3 || in.Unsigned != 1 {
		t.Fatalf("after removing checkpoints: %+v %v", in, err)
	}
	if s := in.Status(time.Now().Add(Heartbeat+10*time.Minute), DefaultCheckpointEvery); s != IntegrityStale {
		t.Fatalf("status %s, want stale", s)
	}
	// The anchor kept outside the database shows the rollback at once,
	// and the signer refuses to sign the truncated chain.
	anchor := anchors[org.ID]
	if anchor.Seq != 5 {
		t.Fatalf("anchor %+v", anchor)
	}
	if _, err := VerifyIntegrity(ctx, db, org.ID, keys, &anchor); !errors.Is(err, ErrBroken) {
		t.Fatalf("rollback against the anchor: %v", err)
	}
	clock = clock.Add(Heartbeat + time.Second)
	before := signer.n
	if _, err := cp.Pass(ctx); !errors.Is(err, ErrBroken) {
		t.Fatalf("signing a rolled back chain: %v", err)
	}
	if signer.n != before+1 { // the system organization only
		t.Fatalf("signed %d after the rollback", signer.n-before)
	}
	in, err = VerifyIntegrity(ctx, db, org.ID, keys, nil)
	if err != nil || in.LastCheckpoint.Seq != 3 {
		t.Fatalf("after the refused pass: %+v %v", in, err)
	}

	// The application cannot change or remove a checkpoint.
	for _, q := range []string{"UPDATE audit_checkpoints SET key_version = 2", "DELETE FROM audit_checkpoints"} {
		if err := db.InOrg(ctx, org.ID, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q); return err }); err == nil {
			t.Errorf("%s allowed", q)
		}
	}
}

func TestKeysEncoding(t *testing.T) {
	pub, _ := newKey(t)
	b, err := EncodeKeys(Keys{3: pub})
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseKeys(b)
	if err != nil || !k[3].Equal(pub) {
		t.Fatalf("round trip: %v %v", k, err)
	}
	for _, bad := range []string{`{}`, `[]`, `{"x":"AA=="}`, `{"1":"AA=="}`} {
		if _, err := ParseKeys([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
