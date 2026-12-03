// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package lease keeps the one instance of a Community service (ADR-0114):
// each service of a Community installation runs as one instance, which
// holds its kind's lease while it serves. The lease is a row the control
// plane keeps in its database; an instance renews it well before it
// expires and stops when another instance holds it.
package lease

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// TTL is how long a lease lasts without being renewed: an instance that
// stopped without releasing its lease is replaced after it.
const TTL = 60 * time.Second

// ErrHeld is what Take returns while another instance holds the lease.
var ErrHeld = errors.New("another instance of this service is running: " +
	"the Community edition runs one instance of each service; several are the Enterprise edition's (ADR-0114)")

// Keeper takes and keeps a lease.
type Keeper struct {
	// Take takes or renews the lease; ErrHeld (wrapped or not) while
	// another instance holds it, another error when it cannot tell.
	Take func(ctx context.Context) error
	// Release gives the lease up at shutdown, so that a successor need
	// not wait for it to expire. Nil: it expires.
	Release func(ctx context.Context) error
	Log     *slog.Logger
	// Every is the renewal period (TTL/3 when zero); Wait how long
	// Acquire keeps trying (2 minutes when zero); Retry the pause between
	// its tries (5 seconds when zero).
	Every, Wait, Retry time.Duration
}

func (k Keeper) every() time.Duration {
	if k.Every > 0 {
		return k.Every
	}
	return TTL / 3
}

// Acquire takes the lease, waiting for an earlier instance's to expire or
// for the control plane to answer, at most Wait. It returns ErrHeld when
// another instance still holds it then.
func (k Keeper) Acquire(ctx context.Context) error {
	wait, retry := k.Wait, k.Retry
	if wait <= 0 {
		wait = 2 * time.Minute
	}
	if retry <= 0 {
		retry = 5 * time.Second
	}
	deadline := time.Now().Add(wait)
	warned := false
	for {
		err := k.Take(ctx)
		if err == nil {
			return nil
		}
		if time.Now().Add(retry).After(deadline) {
			if errors.Is(err, ErrHeld) {
				return ErrHeld
			}
			return fmt.Errorf("instance lease: %w", err)
		}
		if !warned {
			if errors.Is(err, ErrHeld) {
				k.Log.Warn("another instance holds this service's lease; waiting for it to stop or expire", "ttl", TTL.String())
			} else {
				k.Log.Warn("cannot take this service's instance lease yet; retrying", "error", err.Error())
			}
			warned = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(retry):
		}
	}
}

// Run renews the lease until ctx ends, then releases it. It returns
// ErrHeld when another instance took it meanwhile (after this one could
// not renew it for TTL); other failures to renew are logged and retried.
func (k Keeper) Run(ctx context.Context) error {
	t := time.NewTicker(k.every())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if k.Release != nil {
				rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				if err := k.Release(rctx); err != nil {
					k.Log.Warn("instance lease not released; it expires", "error", err.Error(), "ttl", TTL.String())
				}
			}
			return nil
		case <-t.C:
			err := k.Take(ctx)
			switch {
			case err == nil, ctx.Err() != nil:
			case errors.Is(err, ErrHeld):
				return ErrHeld
			default:
				k.Log.Warn("instance lease not renewed", "error", err.Error())
			}
		}
	}
}
