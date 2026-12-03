// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package idempotency

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestDo(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	u, err := iam.New(db).CreateUser(ctx, iam.UserCreate{Username: "alice", DisplayName: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := iam.New(db).CreateUser(ctx, iam.UserCreate{Username: "bob", DisplayName: "Bob"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	clock := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	calls := 0
	op := func(context.Context, pgx.Tx) (Response, error) {
		calls++
		return Response{Status: 201, Body: []byte(`{"n":1}`), Location: "/x"}, nil
	}
	do := func(user uuid.UUID, key, body string, fn Op) (Response, bool, error) {
		return s.Do(ctx, uuid.Nil, user, "create", key, []byte(body), fn)
	}

	if _, replayed, err := do(u.ID, "key-00000001", "a", op); err != nil || replayed || calls != 1 {
		t.Fatalf("first: %v %v %d", replayed, err, calls)
	}
	r, replayed, err := do(u.ID, "key-00000001", "a", op)
	if err != nil || !replayed || calls != 1 || r.Status != 201 || r.Location != "/x" || string(r.Body) != `{"n":1}` {
		t.Fatalf("replay: %+v %v %v %d", r, replayed, err, calls)
	}
	if _, _, err := do(u.ID, "key-00000001", "b", op); !errors.Is(err, ErrKeyReused) {
		t.Errorf("different body: %v", err)
	}
	// Keys are per user.
	if _, replayed, err := do(other.ID, "key-00000001", "a", op); err != nil || replayed || calls != 2 {
		t.Errorf("other user: %v %v %d", replayed, err, calls)
	}
	// Failures are not recorded.
	boom := errors.New("boom")
	if _, _, err := do(u.ID, "key-00000002", "a", func(context.Context, pgx.Tx) (Response, error) { return Response{}, boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, replayed, err := do(u.ID, "key-00000002", "a", op); err != nil || replayed {
		t.Errorf("after failure: %v %v", replayed, err)
	}
	// Expiry.
	clock = clock.Add(TTL + time.Second)
	if _, replayed, err := do(u.ID, "key-00000001", "b", op); err != nil || replayed {
		t.Errorf("after expiry: %v %v", replayed, err)
	}
	// No key: always runs.
	before := calls
	for range 2 {
		if _, replayed, _ := do(u.ID, "", "a", op); replayed {
			t.Error("replayed without key")
		}
	}
	if calls != before+2 {
		t.Errorf("calls %d", calls-before)
	}
}

// The operation's writes and the replay record commit together, on the
// connection of the record's transaction.
func TestDoAtomic(t *testing.T) {
	db := storetest.MigratedConns(t, 1) // a second connection would deadlock
	ctx := t.Context()
	u, err := iam.New(db).CreateUser(ctx, iam.UserCreate{Username: "alice", DisplayName: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	create := func(slug string, after error) Op {
		return func(ctx context.Context, tx pgx.Tx) (Response, error) {
			o, err := iam.CreateOrganizationTx(ctx, tx, slug, "Acme")
			if errors.Is(err, iam.ErrConflict) {
				return Response{Status: 409, Body: []byte(`{"code":"SLUG_TAKEN"}`)}, nil
			} else if err != nil {
				return Response{}, err
			}
			return Response{Status: 201, Body: []byte(o.ID.String())}, after
		}
	}
	exists := func(slug string) bool {
		_, err := iam.New(db).GetOrganizationBySlug(ctx, slug)
		return err == nil
	}

	// A failure after the write leaves no organization behind.
	boom := errors.New("boom")
	if _, _, err := s.Do(ctx, uuid.Nil, u.ID, "create", "key-00000001", []byte("a"), create("acme", boom)); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if exists("acme") {
		t.Fatal("organization kept although the operation failed")
	}
	// The retry creates it, and the next retry replays the same answer.
	first, replayed, err := s.Do(ctx, uuid.Nil, u.ID, "create", "key-00000001", []byte("a"), create("acme", nil))
	if err != nil || replayed || first.Status != 201 || !exists("acme") {
		t.Fatalf("retry: %+v %v %v", first, replayed, err)
	}
	again, replayed, err := s.Do(ctx, uuid.Nil, u.ID, "create", "key-00000001", []byte("a"), create("acme", nil))
	if err != nil || !replayed || string(again.Body) != string(first.Body) {
		t.Fatalf("replay: %+v %v %v", again, replayed, err)
	}
	// A failed statement inside the operation does not abort the record:
	// the conflict answer is recorded and replayed.
	r, _, err := s.Do(ctx, uuid.Nil, u.ID, "create", "key-00000002", []byte("b"), create("acme", nil))
	if err != nil || r.Status != 409 {
		t.Fatalf("conflict: %+v %v", r, err)
	}
	r, replayed, err = s.Do(ctx, uuid.Nil, u.ID, "create", "key-00000002", []byte("b"), create("other", nil))
	if err != nil || !replayed || r.Status != 409 || exists("other") {
		t.Fatalf("conflict replay: %+v %v %v", r, replayed, err)
	}
	// Without a key the operation still runs in one transaction.
	if r, _, err := s.Do(ctx, uuid.Nil, u.ID, "create", "", nil, create("beta", nil)); err != nil || r.Status != 201 || !exists("beta") {
		t.Fatalf("no key: %+v %v", r, err)
	}
}
