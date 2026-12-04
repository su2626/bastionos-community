// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/openbao"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

// slowWrap is a vault that answers only once released.
type slowWrap struct {
	in      chan struct{}
	release chan struct{}
}

func (w slowWrap) Wrap(ctx context.Context, path string, version int) (openbao.WrappedSecret, error) {
	w.in <- struct{}{}
	select {
	case <-w.release:
		return openbao.WrappedSecret{Path: path, Version: version}, nil
	case <-ctx.Done():
		return openbao.WrappedSecret{}, ctx.Err()
	}
}

// hookWrap runs hook, once, while the vault is asked.
type hookWrap struct {
	hook  func()
	calls []int
}

func (w *hookWrap) Wrap(_ context.Context, path string, version int) (openbao.WrappedSecret, error) {
	w.calls = append(w.calls, version)
	if w.hook != nil {
		hook := w.hook
		w.hook = nil
		hook()
	}
	return openbao.WrappedSecret{Path: path, Version: version}, nil
}

func poolFixture(t *testing.T, pool int) (*Store, *iam.Store, uuid.UUID, Account, *memVault) {
	t.Helper()
	db := storetest.MigratedConns(t, pool)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	asset, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "web-01", Address: "10.0.0.1", Platform: "linux"})
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.CreateAccount(ctx, acme.ID, asset.ID, AccountCreate{Username: "root", CredentialType: CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	v := newMemVault()
	if _, err := s.SetSecret(ctx, v, acme.ID, root.ID, Secret{Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	return s, ids, acme.ID, root, v
}

// As many checkouts as the pool has connections wait on a slow vault: the
// database must stay available to everything else.
func TestCheckoutHoldsNoConnectionDuringVaultCall(t *testing.T) {
	const pool = 4
	s, ids, org, root, _ := poolFixture(t, pool)
	ctx := t.Context()
	w := slowWrap{in: make(chan struct{}, pool), release: make(chan struct{})}
	var wg sync.WaitGroup
	errs := make([]error, pool)
	for i := range pool {
		wg.Go(func() { _, _, errs[i] = s.CheckoutSecret(ctx, w, org, root.ID) })
	}
	for range pool {
		<-w.in // every checkout is now waiting on the vault
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, err := ids.CreateOrganization(cctx, "other", "Other")
	close(w.release)
	wg.Wait()
	if err != nil {
		t.Fatalf("unrelated request while %d checkouts wait on the vault: %v", pool, err)
	}
	for _, err := range errs {
		if err != nil {
			t.Fatalf("checkout: %v", err)
		}
	}
}

// A vault that does not answer fails the checkout after the deadline of a
// vault call, not after the client's own timeout.
func TestCheckoutVaultDeadline(t *testing.T) {
	s, _, org, root, _ := poolFixture(t, 2)
	w := slowWrap{in: make(chan struct{}, 1), release: make(chan struct{})}
	start := time.Now()
	_, _, err := s.CheckoutSecret(t.Context(), w, org, root.ID)
	if !errors.Is(err, ErrVaultUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want ErrVaultUnavailable and a deadline", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("checkout took %s", d)
	}
}

// A secret replaced, deleted or disabled while the vault is asked is never
// handed out in its old version.
func TestCheckoutRevalidatesAfterVaultCall(t *testing.T) {
	s, _, org, root, v := poolFixture(t, 4)
	ctx := t.Context()

	w := &hookWrap{hook: func() {
		if _, err := s.SetSecret(ctx, v, org, root.ID, Secret{Password: "new"}); err != nil {
			t.Error(err)
		}
	}}
	out, _, err := s.CheckoutSecret(ctx, w, org, root.ID)
	if err != nil || out.Version != 2 || len(w.calls) != 2 {
		t.Fatalf("replaced: version %d, calls %v, err %v; want version 2 after a second call", out.Version, w.calls, err)
	}

	w = &hookWrap{hook: func() {
		if _, err := s.DeleteSecret(ctx, v, org, root.ID); err != nil {
			t.Error(err)
		}
	}}
	if _, _, err := s.CheckoutSecret(ctx, w, org, root.ID); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("deleted: err = %v, want ErrNoSecret", err)
	}

	// Replaced at every attempt: the checkout gives up.
	if _, err := s.SetSecret(ctx, v, org, root.ID, Secret{Password: "a"}); err != nil {
		t.Fatal(err)
	}
	always := wrapFunc(func() {
		if _, err := s.SetSecret(ctx, v, org, root.ID, Secret{Password: "b"}); err != nil {
			t.Error(err)
		}
	})
	if _, _, err := s.CheckoutSecret(ctx, always, org, root.ID); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("always replaced: err = %v, want ErrVaultUnavailable", err)
	}
}

type wrapFunc func()

func (f wrapFunc) Wrap(_ context.Context, path string, version int) (openbao.WrappedSecret, error) {
	f()
	return openbao.WrappedSecret{Path: path, Version: version}, nil
}
