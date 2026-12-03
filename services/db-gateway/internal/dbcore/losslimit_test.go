// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/losslimit"
)

type heardCP struct {
	flakyCP
	down  atomic.Bool
	heard time.Duration
}

func (c *heardCP) Heartbeat(context.Context, Grant) (bool, error) {
	if c.down.Load() {
		return false, errors.New("control plane unreachable")
	}
	return false, nil
}

func (c *heardCP) LossLimit(time.Duration) time.Duration { return c.heard }

// The loss limit heard from the control plane replaces the gateway's own
// (ADR-0047); the listeners of the gateway share it.
func TestLossLimitHeardFromTheControlPlane(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"terminate":false,"loss_limit_seconds":60}`)
	}))
	defer srv.Close()
	heard := &losslimit.Heard{}
	pg := &HTTPControlPlane{Base: srv.URL, Client: srv.Client(), Protocol: "postgresql", LossLimits: heard}
	my := &HTTPControlPlane{Base: srv.URL, Client: srv.Client(), Protocol: "mysql", LossLimits: heard}
	if got := my.LossLimit(15 * time.Minute); got != 15*time.Minute {
		t.Fatalf("before any answer: %v", got)
	}
	if _, err := pg.Heartbeat(t.Context(), Grant{ID: "c", OrgID: "o"}); err != nil {
		t.Fatal(err)
	}
	if got := my.LossLimit(15 * time.Minute); got != time.Minute {
		t.Fatalf("heard by another listener: %v", got)
	}
	// Without a holder, the gateway's own limit stays.
	alone := &HTTPControlPlane{Base: srv.URL, Client: srv.Client()}
	if _, err := alone.Heartbeat(t.Context(), Grant{ID: "c", OrgID: "o"}); err != nil {
		t.Fatal(err)
	}
	if got := alone.LossLimit(time.Hour); got != time.Hour {
		t.Fatalf("no holder: %v", got)
	}

	// The heartbeat loop applies it: the gateway's own limit is an hour,
	// the one heard 150ms.
	cp := &heardCP{heard: 150 * time.Millisecond}
	l := life(cp)
	l.HeartbeatInterval, l.ControlPlaneLossLimit = 20*time.Millisecond, time.Hour
	done := make(chan string, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go l.Heartbeat(ctx, Grant{ID: "c"}, done)
	time.Sleep(60 * time.Millisecond)
	cp.down.Store(true)
	select {
	case r := <-done:
		if r != ReasonControlPlaneLost {
			t.Fatalf("ended with %q", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection outlived the limit heard from the control plane")
	}
}
