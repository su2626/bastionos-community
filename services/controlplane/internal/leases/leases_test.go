// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package leases

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/lease"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestOneHolderAtATime(t *testing.T) {
	db := storetest.Migrated(t)
	s := New(db)
	ctx := t.Context()
	if err := s.Take(ctx, "ssh-gateway", "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.Take(ctx, "ssh-gateway", "a"); err != nil {
		t.Fatalf("renewal: %v", err)
	}
	if err := s.Take(ctx, "ssh-gateway", "b"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("second holder: %v", err)
	}
	// Kinds are independent.
	if err := s.Take(ctx, KindControlPlane, "b"); err != nil {
		t.Fatal(err)
	}
	// Another holder's release does nothing.
	if err := s.Release(ctx, "ssh-gateway", "b"); err != nil {
		t.Fatal(err)
	}
	if err := s.Take(ctx, "ssh-gateway", "b"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("after a stranger's release: %v", err)
	}
	// Released: the next one takes it at once.
	if err := s.Release(ctx, "ssh-gateway", "a"); err != nil {
		t.Fatal(err)
	}
	if err := s.Take(ctx, "ssh-gateway", "b"); err != nil {
		t.Fatal(err)
	}
	// Expired: taken over.
	if err := db.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE instance_leases SET expires_at = now() - interval '1 second' WHERE kind = 'ssh-gateway'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Take(ctx, "ssh-gateway", "c"); err != nil {
		t.Fatalf("expired: %v", err)
	}
	if err := s.Take(ctx, "ssh-gateway", "b"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("the former holder: %v", err)
	}
	for _, c := range [][2]string{{"", "a"}, {"Bad", "a"}, {"ok", ""}, {"ok", "a\nb"}} {
		if err := s.Take(ctx, c[0], c[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q %q: %v", c[0], c[1], err)
		}
	}
}

// The services of the node whose control plane is active serve; those of
// another node wait, and take over from it (ADR-0143).
func TestGatewaysFollowTheActiveNode(t *testing.T) {
	db := storetest.Migrated(t)
	s := New(db)
	ctx := t.Context()
	// B's gateway came up first, before any control plane held the lease.
	if err := s.Take(ctx, "ssh-gateway", "b#gw/1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Take(ctx, KindControlPlane, "a#cp/1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Take(ctx, KindControlPlane, "b#cp/2"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("second control plane: %v", err)
	}
	// A is active: its gateway takes the lease from B's at once.
	if err := s.Take(ctx, "ssh-gateway", "a#gw/2"); err != nil {
		t.Fatalf("active node's gateway: %v", err)
	}
	if err := s.Take(ctx, "ssh-gateway", "b#gw/1"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("standby node's gateway: %v", err)
	}
	// Even with no gateway lease held, B's gateway waits.
	if err := s.Take(ctx, "db-gateway", "b#db/1"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("standby node's database gateway: %v", err)
	}
	// A's control plane stops: B becomes the active node.
	if err := s.Release(ctx, KindControlPlane, "a#cp/1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Take(ctx, KindControlPlane, "b#cp/2"); err != nil {
		t.Fatal(err)
	}
	if err := s.Take(ctx, "ssh-gateway", "b#gw/1"); err != nil {
		t.Fatalf("taking over: %v", err)
	}
	if err := s.Take(ctx, "ssh-gateway", "a#gw/2"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("former active node's gateway: %v", err)
	}
	// Without nodes, nothing changes (one Kubernetes cluster).
	if err := s.Take(ctx, "db-gateway", "db/2"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("no node while one is active: %v", err)
	}
}

func TestPolicyModes(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	mode := ModeSingle
	p := Policy{Store: New(db), Mode: func(context.Context) (Mode, error) { return mode, nil }}
	if err := p.Take(ctx, "ssh-gateway", "a"); err != nil {
		t.Fatal(err)
	}
	if err := p.Take(ctx, "ssh-gateway", "b"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("single: %v", err)
	}
	mode = ModeStandby
	if err := p.Take(ctx, "ssh-gateway", "b"); !errors.Is(err, lease.ErrStandby) {
		t.Fatalf("standby: %v", err)
	}
	mode = ModeEvery
	if err := p.Take(ctx, "ssh-gateway", "b"); err != nil {
		t.Fatalf("every: %v", err)
	}
	if err := p.Take(ctx, "ssh-gateway", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid holder: %v", err)
	}
	// The license cannot be read: no answer, the instance retries.
	p.Mode = func(context.Context) (Mode, error) { return 0, errors.New("database down") }
	if err := p.Take(ctx, "ssh-gateway", "b"); err == nil || errors.Is(err, lease.ErrHeld) {
		t.Fatalf("mode unknown: %v", err)
	}
	// Nil mode is single.
	p.Mode = nil
	if err := p.Take(ctx, "ssh-gateway", "b"); !errors.Is(err, lease.ErrHeld) {
		t.Fatalf("nil mode: %v", err)
	}
}
