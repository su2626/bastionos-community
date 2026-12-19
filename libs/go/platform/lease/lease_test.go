// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package lease

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestAcquireWaitsForTheEarlierInstance(t *testing.T) {
	var n atomic.Int32
	k := Keeper{Log: discard, Retry: time.Millisecond, Wait: time.Second, Take: func(context.Context) error {
		switch n.Add(1) {
		case 1:
			return errors.New("connection refused")
		case 2, 3:
			return ErrHeld
		}
		return nil
	}}
	if err := k.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 4 {
		t.Fatalf("%d tries", n.Load())
	}
}

func TestAcquireGivesUpWhileHeld(t *testing.T) {
	k := Keeper{Log: discard, Retry: time.Millisecond, Wait: 20 * time.Millisecond,
		Take: func(context.Context) error { return ErrHeld }}
	if err := k.Acquire(t.Context()); !errors.Is(err, ErrHeld) {
		t.Fatalf("got %v", err)
	}
	k.Take = func(context.Context) error { return errors.New("down") }
	if err := k.Acquire(t.Context()); err == nil || errors.Is(err, ErrHeld) {
		t.Fatalf("got %v", err)
	}
}

func TestRunStopsWhenTakenOverAndReleasesAtShutdown(t *testing.T) {
	var n atomic.Int32
	k := Keeper{Log: discard, Every: time.Millisecond, Take: func(context.Context) error {
		if n.Add(1) == 3 {
			return ErrHeld
		}
		return errors.New("timeout")
	}}
	if err := k.Run(t.Context()); !errors.Is(err, ErrHeld) {
		t.Fatalf("got %v", err)
	}

	var released atomic.Bool
	k = Keeper{Log: discard, Every: time.Millisecond, Take: func(context.Context) error { return nil },
		Release: func(ctx context.Context) error {
			if ctx.Err() != nil {
				t.Error("released with an ended context")
			}
			released.Store(true)
			return nil
		}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := k.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !released.Load() {
		t.Fatal("not released")
	}
}

// A standby waits as long as it takes (ADR-0143): past Wait, with its
// health served meanwhile, and takes over when the lease frees.
func TestAcquireStandsByWithoutLimit(t *testing.T) {
	var n, started, stopped atomic.Int32
	k := Keeper{Log: discard, Retry: time.Millisecond, Wait: 5 * time.Millisecond,
		Take: func(context.Context) error {
			if n.Add(1) < 50 {
				return ErrStandby
			}
			return nil
		},
		Standby: func() func() {
			started.Add(1)
			return func() { stopped.Add(1) }
		}}
	if err := k.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if started.Load() != 1 || stopped.Load() != 1 {
		t.Fatalf("standby started %d, stopped %d", started.Load(), stopped.Load())
	}
	// Cancelled while standing by: the standby health stops too.
	started.Store(0)
	stopped.Store(0)
	k.Take = func(context.Context) error { return ErrStandby }
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := k.Acquire(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if started.Load() != 1 || stopped.Load() != 1 {
		t.Fatalf("standby started %d, stopped %d", started.Load(), stopped.Load())
	}
}

func TestRunStepsDownWhenPutOnStandby(t *testing.T) {
	k := Keeper{Log: discard, Every: time.Millisecond,
		Take: func(context.Context) error { return ErrStandby }}
	if err := k.Run(t.Context()); !errors.Is(err, ErrStandby) {
		t.Fatalf("got %v", err)
	}
}

func TestHolderNode(t *testing.T) {
	if h := Holder("bastion-a", "host/1"); h != "bastion-a#host/1" || NodeOf(h) != "bastion-a" {
		t.Fatal(h)
	}
	if h := Holder("", "host/1"); h != "host/1" || NodeOf(h) != "" {
		t.Fatal(h)
	}
	for n, ok := range map[string]bool{"a": true, "bastion-1.lan": true, "": false, "A": false, "a#b": false, "a/b": false} {
		if ValidNode(n) != ok {
			t.Errorf("%q", n)
		}
	}
}

func TestRunHandsOverOnRequest(t *testing.T) {
	handover := make(chan struct{})
	var released atomic.Bool
	k := Keeper{Log: discard, Every: time.Hour, Handover: handover,
		Take:    func(context.Context) error { return nil },
		Release: func(context.Context) error { released.Store(true); return nil }}
	close(handover)
	if err := k.Run(t.Context()); !errors.Is(err, ErrHandover) || !released.Load() {
		t.Fatalf("got %v, released %v", err, released.Load())
	}
}

// The control plane of a machine on standby does not answer: an instance
// that takes its lease there stands by with it instead of failing, and an
// active one whose control plane went on standby steps down (ADR-0146).
func TestPeerStandby(t *testing.T) {
	unreachable := errors.New("control plane unreachable")
	var peer atomic.Bool
	peer.Store(true)
	var n atomic.Int32
	k := Keeper{Log: discard, Retry: time.Millisecond, Wait: 5 * time.Millisecond,
		PeerStandby: func(context.Context) bool { return peer.Load() },
		Take: func(context.Context) error {
			if n.Add(1) < 50 {
				return unreachable
			}
			return nil
		}}
	if err := k.Acquire(t.Context()); err != nil {
		t.Fatalf("standing by with its control plane: %v", err)
	}
	// Not on standby: the usual limit.
	peer.Store(false)
	k.Take = func(context.Context) error { return unreachable }
	if err := k.Acquire(t.Context()); err == nil || errors.Is(err, ErrStandby) {
		t.Fatalf("got %v", err)
	}
	k.Every = time.Millisecond
	peer.Store(true)
	if err := k.Run(t.Context()); !errors.Is(err, ErrStandby) {
		t.Fatalf("run: got %v", err)
	}
}

func TestStandbyAt(t *testing.T) {
	status := "standby"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"status":"` + status + `","checks":{}}`))
	}))
	defer srv.Close()
	f := StandbyAt(srv.URL + "/")
	if !f(t.Context()) {
		t.Fatal("standby not seen")
	}
	status = "not_ready"
	if f(t.Context()) {
		t.Fatal("not ready taken for standby")
	}
	srv.Close()
	if f(t.Context()) {
		t.Fatal("no answer taken for standby")
	}
	if StandbyAt("") != nil {
		t.Fatal("no URL")
	}
}

// An instance that lost its lease takes it again when it can, before its
// step-down ended, and renews it on (ADR-0149).
func TestKeepServesAgainWhenTheLeaseComesBack(t *testing.T) {
	var n atomic.Int32
	k := Keeper{Log: discard, Every: time.Millisecond, Retry: time.Millisecond, Take: func(context.Context) error {
		switch n.Add(1) {
		case 1, 3, 4: // lost, then held by another while stepping down
			return ErrStandby
		case 6: // lost for good
			return ErrHeld
		}
		if n.Load() > 6 {
			return ErrHeld
		}
		return nil // taken again, then renewed
	}}
	ctx, cancel := context.WithCancel(t.Context())
	var stepped, resumed atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		k.Keep(ctx, 0, func(err error) {
			if !errors.Is(err, ErrStandby) && !errors.Is(err, ErrHeld) {
				t.Errorf("step down for %v", err)
			}
			stepped.Add(1)
		}, func() { resumed.Add(1) })
	}()
	deadline := time.Now().Add(5 * time.Second)
	for stepped.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if stepped.Load() != 3 || resumed.Load() != 2 {
		t.Fatalf("stepped down %d times, resumed %d", stepped.Load(), resumed.Load())
	}
}
