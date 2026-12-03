// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package dbcore

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// flakyCP fails its first calls, then answers.
type flakyCP struct {
	mu       sync.Mutex
	fails    int   // calls that fail before one succeeds
	err      error // what they fail with
	commands int
	ends     int
}

func (c *flakyCP) Database(context.Context, string, string, string) (Grant, error) {
	return Grant{}, nil
}
func (c *flakyCP) Start(context.Context, Grant) error             { return nil }
func (c *flakyCP) Heartbeat(context.Context, Grant) (bool, error) { return false, nil }
func (c *flakyCP) fail() error {
	if c.fails > 0 {
		c.fails--
		return c.err
	}
	return nil
}

func (c *flakyCP) Commands(context.Context, Grant, []CommandItem) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.commands++
	return c.fail()
}

func (c *flakyCP) End(context.Context, Grant, bool, string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ends++
	return c.fail()
}

func (c *flakyCP) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.commands, c.ends
}

func life(cp ControlPlane) *Life {
	return &Life{CP: cp, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), RecordDelays: []time.Duration{time.Millisecond, time.Millisecond},
		ReportPatience: time.Second, retry: 10 * time.Millisecond}
}

// A statement is recorded within three attempts, or refused (ADR-0049).
func TestRecord(t *testing.T) {
	down := errors.New("unreachable")
	for _, tc := range []struct {
		name     string
		fails    int
		err      error
		ok       bool
		attempts int
	}{
		{"at once", 0, nil, true, 1},
		{"third attempt", 2, down, true, 3},
		{"control plane lost", 3, down, false, 3},
		{"server error", 3, &APIError{Status: 503}, false, 3},
		{"refusal is final", 1, &APIError{Status: 409, Code: "CONNECTION_STATE"}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := &flakyCP{fails: tc.fails, err: tc.err}
			if ok := life(cp).Record(Grant{ID: "c"}, Statement("SELECT 1", PostgreSQL)); ok != tc.ok {
				t.Fatalf("recorded %v", ok)
			}
			if n, _ := cp.counts(); n != tc.attempts {
				t.Fatalf("%d attempts", n)
			}
		})
	}
}

// An end the control plane cannot record is retried in the background
// (ADR-0039 for the SSH gateway, ADR-0049 here).
func TestEndRetriedInTheBackground(t *testing.T) {
	cp := &flakyCP{fails: 3, err: errors.New("unreachable")}
	life(cp).End(Grant{ID: "c"}, false, "client_closed")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ends := cp.counts(); ends == 4 {
			break
		}
		if time.Now().After(deadline) {
			_, ends := cp.counts()
			t.Fatalf("%d attempts", ends)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A refusal is not retried.
	cp = &flakyCP{fails: 1, err: &APIError{Status: 409, Code: "CONNECTION_STATE"}}
	life(cp).End(Grant{ID: "c"}, false, "client_closed")
	time.Sleep(100 * time.Millisecond)
	if _, ends := cp.counts(); ends != 1 {
		t.Fatalf("refused end retried: %d attempts", ends)
	}
}
