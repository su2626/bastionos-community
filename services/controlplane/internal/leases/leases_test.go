// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package leases

import (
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
