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
	// The closed listener frees its port, which another test running at the
	// same time may take: a dial that connects proves nothing, so what is
	// checked is that the gate took no new connection.
	if c, err := net.DialTimeout("tcp", raw.Addr().String(), time.Second); err == nil {
		_ = c.Close()
	}
	if g.Open() != 2 {
		t.Fatalf("open %d while draining, want 2: a new connection was taken", g.Open())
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

// A gate that resumes takes connections again on the listener Serve opens
// again, while what the drained listener took goes on (ADR-0149).
func TestServeOpensAgainOnResume(t *testing.T) {
	g := New()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := raw.Addr().String()
	held := make(chan net.Conn, 4)
	serve := func(ctx context.Context, ln net.Listener) error {
		ln = g.Listener(ln)
		stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
		defer stop()
		for {
			c, err := ln.Accept()
			if err != nil {
				return err
			}
			held <- c
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() {
		served <- g.Serve(ctx, raw, func() (net.Listener, error) { return net.Listen("tcp", addr) }, serve)
	}()
	first, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Close() }()
	open := <-held
	drained := make(chan int64, 1)
	go func() { drained <- g.Drain(context.Background()) }()
	deadline := time.Now().Add(5 * time.Second)
	// Draining is seen once the listener is closed: a connection tried
	// before could still be taken, and would count as open.
	for !g.Draining() {
		if time.Now().After(deadline) {
			t.Fatal("not draining")
		}
		time.Sleep(time.Millisecond)
	}
	if c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("still taking connections while draining")
	}
	g.Resume()
	if left := <-drained; left != 1 || g.Draining() {
		t.Fatalf("drain ended with %d open, draining %v", left, g.Draining())
	}
	var again net.Conn
	for again == nil {
		if again, err = net.Dial("tcp", addr); err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("not taking connections after Resume: %v", err)
			}
			again = nil
			time.Sleep(10 * time.Millisecond)
		}
	}
	defer func() { _ = again.Close() }()
	<-held
	if g.Open() != 2 {
		t.Fatalf("open %d, want 2 (the first one still counted)", g.Open())
	}
	_ = open.Close()
	cancel()
	if err := <-served; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}
