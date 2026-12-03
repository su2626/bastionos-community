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

func TestPatiently(t *testing.T) {
	unavailable := &APIError{Status: 500, Code: "INTERNAL"}
	n := 0
	err := patiently(time.Second, time.Millisecond, func() error {
		n++
		if n < 3 {
			return unavailable
		}
		return nil
	}, nil)
	if err != nil || n != 3 {
		t.Fatalf("retried until it passed: %v after %d", err, n)
	}
	n = 0
	refused := &APIError{Status: 409, Code: "CONNECTION_STATE"}
	if err := patiently(time.Second, time.Millisecond, func() error { n++; return refused }, nil); !errors.Is(err, refused) || n != 1 {
		t.Fatalf("a refusal is final: %v after %d", err, n)
	}
	n = 0
	start := time.Now()
	if err := patiently(50*time.Millisecond, 10*time.Millisecond, func() error { n++; return errors.New("unreachable") }, nil); err == nil ||
		time.Since(start) > 200*time.Millisecond || n < 2 {
		t.Fatalf("patience: %v after %d attempts in %s", err, n, time.Since(start))
	}
}

// endCP fails the first ends as an unreachable control plane would.
type endCP struct {
	ControlPlane
	mu    sync.Mutex
	fails int
	ends  []string
}

func (c *endCP) End(_ context.Context, _ Grant, _ bool, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fails > 0 {
		c.fails--
		return &APIError{Status: 503, Code: "UNAVAILABLE"}
	}
	c.ends = append(c.ends, reason)
	return nil
}

// The end of a connection the control plane could not record is recorded
// once it can (ADR-0039).
func TestEndRecordedLate(t *testing.T) {
	cp := &endCP{fails: 1}
	s := &Server{CP: cp, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ReportPatience: time.Minute}
	s.end(Grant{ID: "c1"}, false, "client_disconnected")
	deadline := time.Now().Add(15 * time.Second)
	for {
		cp.mu.Lock()
		ends := append([]string(nil), cp.ends...)
		cp.mu.Unlock()
		if len(ends) == 1 && ends[0] == "client_disconnected" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("ends: %q", ends)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
