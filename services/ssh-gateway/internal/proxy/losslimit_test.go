// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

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

// heardCP answers heartbeats until down is set, and reports a loss limit
// heard from the control plane.
type heardCP struct {
	ControlPlane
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
// (ADR-0047), and is kept while the control plane is out of reach.
func TestLossLimitHeardFromTheControlPlane(t *testing.T) {
	// The HTTP client keeps the last limit of a heartbeat answer.
	answer := `{"terminate":false,"loss_limit_seconds":60}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	cp := &HTTPControlPlane{Base: srv.URL, Client: srv.Client()}
	s := &Server{CP: cp, ControlPlaneLossLimit: 15 * time.Minute}
	if got := s.lossLimit(); got != 15*time.Minute {
		t.Fatalf("before any answer: %v", got)
	}
	for _, step := range []struct {
		answer string
		want   time.Duration
	}{
		{`{"terminate":false,"loss_limit_seconds":60}`, time.Minute},
		{`{"terminate":false}`, time.Minute},                              // no setting, or an older control plane: kept
		{`{"terminate":false,"loss_limit_seconds":5}`, time.Minute},       // out of bounds: ignored
		{`{"terminate":false,"loss_limit_seconds":0}`, 0},                 // never
		{`{"terminate":false,"loss_limit_seconds":3600}`, time.Hour},      // changed in the console
		{`{"terminate":false,"loss_limit_seconds":-1}`, 15 * time.Minute}, // back to the gateway's own
	} {
		answer = step.answer
		if _, err := cp.Heartbeat(t.Context(), Grant{ID: "c", OrgID: "o"}); err != nil {
			t.Fatal(err)
		}
		if got := s.lossLimit(); got != step.want {
			t.Fatalf("after %s: %v, want %v", step.answer, got, step.want)
		}
	}

	// The heartbeat loop applies it: the gateway's own limit is an hour,
	// the one heard 150ms.
	hcp := &heardCP{heard: 150 * time.Millisecond}
	s = &Server{CP: hcp, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), HeartbeatInterval: 20 * time.Millisecond,
		ControlPlaneLossLimit: time.Hour}
	done := make(chan string, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go s.heartbeat(ctx, Grant{ID: "c"}, done)
	time.Sleep(60 * time.Millisecond)
	hcp.down.Store(true)
	select {
	case r := <-done:
		if r != ReasonControlPlaneLost {
			t.Fatalf("ended with %q", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection outlived the limit heard from the control plane")
	}
}
