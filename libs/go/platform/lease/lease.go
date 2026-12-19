// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package lease keeps the one serving instance of a service (ADR-0114,
// ADR-0143): each service of a Community installation runs as one
// instance, which holds its kind's lease while it serves; an Enterprise
// Standard installation runs one active instance of each kind and keeps
// the others on standby; Enterprise Ultimate serves with every instance.
// The lease is a row the control plane keeps in its database; an instance
// renews it well before it expires and steps down when another instance
// holds it.
package lease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// TTL is how long a lease lasts without being renewed: an instance that
// stopped without releasing its lease is replaced after it.
const TTL = 60 * time.Second

// ErrHeld is what Take returns while another instance holds the lease.
var ErrHeld = errors.New("another instance of this service is running: " +
	"the Community edition runs one instance of each service; several are the Enterprise edition's (ADR-0114)")

// ErrStandby is what Take returns while another instance holds the lease
// and this one is to wait for it as long as it takes: the active/passive
// high availability of Enterprise Standard (ADR-0143).
var ErrStandby = errors.New("another instance of this service is active: this one is on standby " +
	"and takes over when the active one stops (active/passive, ADR-0143)")

// ErrHandover is what Run returns when the instance gave its lease up on
// request (Keeper.Handover): an administrator moved the service to another
// machine (ADR-0144, "test the failover").
var ErrHandover = errors.New("the lease was handed over on request: another instance takes over")

// Keeper takes and keeps a lease.
type Keeper struct {
	// Take takes or renews the lease; ErrHeld (wrapped or not) while
	// another instance holds it, ErrStandby while another holds it and
	// this one is to wait on standby, another error when it cannot tell.
	Take func(ctx context.Context) error
	// Release gives the lease up at shutdown, so that a successor need
	// not wait for it to expire. Nil: it expires.
	Release func(ctx context.Context) error
	Log     *slog.Logger
	// Every is the renewal period (TTL/3 when zero); Wait how long
	// Acquire keeps trying (2 minutes when zero); Retry the pause between
	// its tries (5 seconds when zero).
	Every, Wait, Retry time.Duration
	// Standby, when set, is called once when Acquire starts waiting on
	// standby (ErrStandby); the function it returns is called when the
	// wait ends. It serves the instance's health meanwhile, so that a
	// standby is alive but not ready.
	Standby func() (stop func())
	// Handover, when it delivers or is closed, makes Run release the lease
	// at once and return ErrHandover. Nil: never.
	Handover <-chan struct{}
	// PeerStandby, when set, tells whether the control plane Take asks
	// waits on standby itself (ADR-0146): its machine is not the active
	// one, so it cannot answer, and this instance stands by with it
	// instead of failing (Acquire) or serving on (Run). Nil: never.
	PeerStandby func(ctx context.Context) bool
}

func (k Keeper) peerStandby(ctx context.Context) bool {
	return k.PeerStandby != nil && k.PeerStandby(ctx)
}

func (k Keeper) every() time.Duration {
	if k.Every > 0 {
		return k.Every
	}
	return TTL / 3
}

// Acquire takes the lease, waiting for an earlier instance's to expire or
// for the control plane to answer, at most Wait. It returns ErrHeld when
// another instance still holds it then. While Take answers ErrStandby it
// waits without limit: the instance is on standby.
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
	var stopStandby func()
	defer func() {
		if stopStandby != nil {
			stopStandby()
		}
	}()
	for {
		err := k.Take(ctx)
		if err == nil {
			if stopStandby != nil {
				k.Log.Info("taking over: this instance is now the active one")
			}
			return nil
		}
		standby := errors.Is(err, ErrStandby) || (!errors.Is(err, ErrHeld) && k.peerStandby(ctx))
		if standby {
			if stopStandby == nil {
				k.Log.Info("on standby: another instance is active; taking over when it stops", "ttl", TTL.String())
				stopStandby = func() {}
				if k.Standby != nil {
					stopStandby = k.Standby()
				}
			}
			// Standing by has no end; a later refusal starts a new wait.
			deadline = time.Now().Add(wait)
		} else if time.Now().Add(retry).After(deadline) {
			if errors.Is(err, ErrHeld) {
				return ErrHeld
			}
			return fmt.Errorf("instance lease: %w", err)
		}
		if !warned && !standby {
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
// ErrHeld or ErrStandby when another instance took it meanwhile (after
// this one could not renew it for TTL, or when the license changed and
// instances that all served must now leave one active); the instance then
// steps down. Other failures to renew are logged and retried: an instance
// that cannot reach the control plane keeps serving.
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
		case <-k.Handover:
			if k.Release != nil {
				rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				if err := k.Release(rctx); err != nil {
					k.Log.Warn("instance lease not released on handover; it expires", "error", err.Error(), "ttl", TTL.String())
				}
			}
			return ErrHandover
		case <-t.C:
			err := k.Take(ctx)
			switch {
			case err == nil, ctx.Err() != nil:
			case errors.Is(err, ErrHeld):
				return ErrHeld
			case errors.Is(err, ErrStandby), !errors.Is(err, ErrHeld) && k.peerStandby(ctx):
				return ErrStandby
			default:
				k.Log.Warn("instance lease not renewed", "error", err.Error())
			}
		}
	}
}

// Keep renews the lease while the instance serves (Run). When the lease is
// lost, stepDown starts the instance's step-down (app.App.StepDown): open
// sessions go on, then it exits. If the lease comes back first (Back,
// waiting after), resume makes the instance serve again, and Keep renews
// on (ADR-0149). It returns when ctx ends.
func (k Keeper) Keep(ctx context.Context, after time.Duration, stepDown func(error), resume func()) {
	for {
		err := k.Run(ctx)
		if err == nil {
			return
		}
		stepDown(err)
		if !k.Back(ctx, after) {
			return
		}
		k.Log.Info("lease taken again before the step-down ended: serving again")
		resume()
	}
}

// Back waits, once Run returned an error and while the instance steps
// down, until it can take its lease again (ADR-0149): its machine became
// the active one again before its open sessions ended. It first waits
// after, so that the instance that took over holds the lease, then tries
// every Retry. It returns true holding the lease, false when ctx ends.
func (k Keeper) Back(ctx context.Context, after time.Duration) bool {
	retry := k.Retry
	if retry <= 0 {
		retry = 5 * time.Second
	}
	wait := after
	for {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
		if k.Take(ctx) == nil && ctx.Err() == nil {
			return true
		}
		wait = retry
	}
}

// NodeSep separates the node from the instance in a holder's name.
const NodeSep = "#"

// Holder names an instance holding a lease: "<node>#<instance>" when the
// operator names the machine it runs on (BASTION_NODE), so that the
// services of one machine are active or on standby together (ADR-0143);
// the instance alone otherwise.
func Holder(node, instance string) string {
	if node == "" {
		return instance
	}
	return node + NodeSep + instance
}

// NodeOf is the node a holder named, "" when none.
func NodeOf(holder string) string {
	node, _, ok := strings.Cut(holder, NodeSep)
	if !ok {
		return ""
	}
	return node
}

// ValidNode reports whether n can name a node: 1 to 63 lowercase
// letters, digits, '-' and '.'.
func ValidNode(n string) bool {
	if n == "" || len(n) > 63 {
		return false
	}
	for _, r := range n {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' {
			return false
		}
	}
	return true
}

// StandbyAt returns a PeerStandby that asks the control plane's health
// (its plain HTTP base URL, BASTION_CONTROLPLANE_URL): /readyz answering
// the status "standby" (ADR-0143). Any other answer, or none, is not.
func StandbyAt(base string) func(ctx context.Context) bool {
	if base == "" {
		return nil
	}
	client := &http.Client{Timeout: 2 * time.Second}
	url := strings.TrimRight(base, "/") + "/readyz"
	return func(ctx context.Context) bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return false
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		var body struct {
			Status string `json:"status"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body) != nil {
			return false
		}
		return body.Status == "standby"
	}
}
