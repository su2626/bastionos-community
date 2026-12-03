// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package lease

import (
	"context"
	"errors"
	"io"
	"log/slog"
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
