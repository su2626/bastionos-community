// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package drain

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestDrainRefusesNewConnectionsAndWaitsForOpenOnes(t *testing.T) {
	g := New()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := g.Listener(raw)
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				acceptErr <- err
				return
			}
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	server := <-accepted
	if g.Open() != 1 {
		t.Fatalf("open %d, want 1", g.Open())
	}
	session := g.Track()
	if g.Open() != 2 {
		t.Fatalf("open %d, want 2", g.Open())
	}

	drained := make(chan int64, 1)
	go func() { drained <- g.Drain(context.Background()) }()
	select {
	case err := <-acceptErr:
		if !errors.Is(err, ErrDraining) {
			t.Fatalf("Accept after Drain: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept still waiting after Drain")
	}
	if _, err := net.DialTimeout("tcp", raw.Addr().String(), time.Second); err == nil {
		t.Fatal("a new connection was accepted while draining")
	}
	select {
	case n := <-drained:
		t.Fatalf("Drain returned with %d still open", n)
	case <-time.After(300 * time.Millisecond):
	}
	_ = server.Close()
	_ = server.Close() // counted once
	session()
	session()
	select {
	case n := <-drained:
		if n != 0 {
			t.Fatalf("Drain returned %d", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Drain did not return once everything was closed")
	}
	if g.Open() != 0 {
		t.Fatalf("open %d after closing, want 0", g.Open())
	}
}

func TestDrainStopsWaitingAtItsDeadline(t *testing.T) {
	g := New()
	done := g.Track()
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if n := g.Drain(ctx); n != 1 {
		t.Fatalf("Drain returned %d, want 1 still open", n)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Drain waited %s", d)
	}
	if !g.Draining() {
		t.Fatal("not draining after Drain")
	}
}

func TestListenerAddedWhileDrainingIsClosed(t *testing.T) {
	g := New()
	g.Drain(context.Background())
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Listener(raw).Accept(); !errors.Is(err, ErrDraining) {
		t.Fatalf("Accept: %v", err)
	}
}
