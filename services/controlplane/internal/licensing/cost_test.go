// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package licensing

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/license"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// rowVersion is the xmin of the license row: it changes with every UPDATE.
func rowVersion(t *testing.T, db *store.DB) string {
	t.Helper()
	var v string
	err := db.InSystem(t.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT xmin::text FROM installation_license WHERE id = 1`).Scan(&v)
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// State writes the license row only when something changes: an overage
// starts or ends, or the clock is more than ClockWriteInterval ahead of
// the latest time seen.
func TestStateWritesOnlyOnChange(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	if _, err := s.State(ctx); err != nil { // stores the first time seen
		t.Fatal(err)
	}
	v := rowVersion(t, db)
	*clock = t0.Add(ClockWriteInterval)
	for range 5 {
		if _, err := s.State(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got := rowVersion(t, db); got != v {
		t.Fatalf("State wrote the license row with nothing to record (%s -> %s)", v, got)
	}
	*clock = t0.Add(ClockWriteInterval + time.Second)
	if _, err := s.State(ctx); err != nil {
		t.Fatal(err)
	}
	if got := rowVersion(t, db); got == v {
		t.Fatal("the latest time seen was not stored after ClockWriteInterval")
	}
	// The clock moved back is still detected against the stored time.
	*clock = t0.Add(-ClockTolerance - time.Second)
	if st, err := s.State(ctx); err != nil || !st.ClockBehind {
		t.Fatalf("clock moved back not detected: %+v %v", st, err)
	}
}

// The feature gate runs before the permission check: N refused calls must
// not cost N license states (W2D D-1).
func TestOpensIsBounded(t *testing.T) {
	s, db, clock := setup(t)
	ctx := t.Context()
	admin := mustUser(t, db, "lic-admin-gate")
	st, err := s.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	inst := st.InstallationID.String()

	before := s.computed.Load()
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if open, err := s.Opens(context.WithoutCancel(ctx), license.FeatureSSO); err != nil || open {
				t.Errorf("no license: open=%v err=%v", open, err)
			}
		})
	}
	wg.Wait()
	for range 50 {
		if open, err := s.Opens(ctx, license.FeatureSSO); err != nil || open {
			t.Fatalf("no license: open=%v err=%v", open, err)
		}
	}
	if n := s.computed.Load() - before; n != 1 {
		t.Fatalf("250 gate checks computed the license state %d times, want 1", n)
	}

	// An import takes effect at once, and so does a removal.
	if _, err := s.Import(ctx, admin, licenseDoc(t, editionPayload("lic-gate", license.EditionBasic, inst)), registryDoc(t, 3)); err != nil {
		t.Fatal(err)
	}
	if open, err := s.Opens(ctx, license.FeatureSSO); err != nil || !open {
		t.Fatalf("after import: open=%v err=%v", open, err)
	}
	if _, err := s.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if open, err := s.Opens(ctx, license.FeatureSSO); err != nil || open {
		t.Fatalf("after removal: open=%v err=%v", open, err)
	}

	// The entry lives FeatureGateTTL, no longer.
	before = s.computed.Load()
	*clock = clock.Add(FeatureGateTTL - time.Second)
	if _, err := s.Opens(ctx, license.FeatureSSO); err != nil || s.computed.Load() != before {
		t.Fatalf("entry dropped before its TTL (err %v)", err)
	}
	*clock = clock.Add(time.Second)
	if _, err := s.Opens(ctx, license.FeatureSSO); err != nil || s.computed.Load() != before+1 {
		t.Fatalf("entry kept after its TTL (err %v)", err)
	}
	// A canceled caller does not poison the gate.
	*clock = clock.Add(FeatureGateTTL)
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Opens(gone, license.FeatureSSO); err == nil {
		t.Fatal("canceled context accepted")
	}
	if open, err := s.Opens(ctx, license.FeatureSSO); err != nil || open {
		t.Fatalf("after a canceled caller: open=%v err=%v", open, err)
	}
}
