// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// claimingCP hands out the grants of queue, one per claim, after failing
// the first fail claims.
type claimingCP struct {
	*fakeCP
	mu      sync.Mutex
	queue   []Grant
	fail    int
	claims  int
	reports []string
}

func (c *claimingCP) ClaimRotation(ctx context.Context, wait time.Duration) (Grant, bool, error) {
	c.mu.Lock()
	c.claims++
	if c.fail > 0 {
		c.fail--
		c.mu.Unlock()
		return Grant{}, false, errors.New("control plane unreachable")
	}
	if len(c.queue) > 0 {
		g := c.queue[0]
		c.queue = c.queue[1:]
		c.mu.Unlock()
		return g, true, nil
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return Grant{}, false, ctx.Err()
	case <-time.After(min(wait, 20*time.Millisecond)):
		return Grant{}, false, nil
	}
}

func (c *claimingCP) Rotation(_ context.Context, g Grant, outcome, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reports = append(c.reports, g.ID+":"+outcome+":"+reason)
	return nil
}

func (c *claimingCP) reported() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.reports...)
}

// TestRunRotations (ADR-0077): the gateway claims the rotations modules
// asked for, after a control plane that did not answer, and refuses and
// reports one that is not a password rotation.
func TestRunRotations(t *testing.T) {
	cp := &claimingCP{fakeCP: &fakeCP{ended: make(chan string, 10)}, fail: 1,
		queue: []Grant{{ID: "c-1", Mode: "ssh", CredentialType: "password", Actions: []string{"connect"}, Rotation: &RotationGrant{ID: "r-1"}}}}
	s := &Server{CP: cp, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		s.RunRotations(ctx, 1)
		close(done)
	}()
	waitFor(t, func() bool { return len(cp.reported()) == 1 })
	if got := cp.reported()[0]; got != "c-1:failed:control_plane_refused" {
		t.Fatalf("reported: %s", got)
	}
	select {
	case e := <-cp.ended:
		if e == "" {
			t.Fatal("not ended")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("connection not ended")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunRotations did not stop")
	}
	// Without a control plane that hands them out, nothing runs.
	(&Server{CP: &fakeCP{}, Log: s.Log}).RunRotations(context.Background(), 2)
}
