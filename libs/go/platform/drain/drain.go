// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package drain lets a gateway stop taking connections at shutdown while
// the open ones go on (ADR-0059).
//
// A Gate wraps the gateway's listeners and counts what is open: each
// accepted connection until it is closed, and each session registered with
// Track (a web terminal, whose HTTP connection may stay open idle). Drain
// closes the listeners, so that new connections are refused, and waits
// until nothing is open or its context ends. What is still open then is
// closed by the service's own shutdown, with the reason gateway_shutdown.
package drain

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ErrDraining is returned by Accept once the gate drains. Servers treat it
// as the end of their listener, not as a failure.
var ErrDraining = errors.New("drain: no new connections, the service is stopping")

// Gate counts open connections and closes its listeners when draining.
type Gate struct {
	open    atomic.Int64
	once    sync.Once
	closing chan struct{}

	mu        sync.Mutex
	listeners []net.Listener
}

// New returns a gate that is not draining.
func New() *Gate { return &Gate{closing: make(chan struct{})} }

// Closing is closed when the gate starts draining.
func (g *Gate) Closing() <-chan struct{} { return g.closing }

// Draining reports whether the gate has started draining.
func (g *Gate) Draining() bool {
	select {
	case <-g.closing:
		return true
	default:
		return false
	}
}

// Open is the number of connections and sessions open.
func (g *Gate) Open() int64 { return g.open.Load() }

// Track counts a session as open until the returned function is called
// (once; later calls do nothing).
func (g *Gate) Track() func() {
	g.open.Add(1)
	var once sync.Once
	return func() { once.Do(func() { g.open.Add(-1) }) }
}

// Listener wraps ln: each connection it accepts is counted until closed,
// and it is closed when the gate drains, Accept then returning ErrDraining.
func (g *Gate) Listener(ln net.Listener) net.Listener {
	g.mu.Lock()
	g.listeners = append(g.listeners, ln)
	g.mu.Unlock()
	if g.Draining() {
		_ = ln.Close()
	}
	return &listener{Listener: ln, g: g}
}

// Run is Drain with the service's log: what was open, then how it ended.
// It is what a gateway registers with app.App.OnDrain.
func (g *Gate) Run(ctx context.Context, log *slog.Logger) {
	log.Info("draining: no new connection, waiting for the open ones to end", "open", g.Open())
	start := time.Now()
	if left := g.Drain(ctx); left > 0 {
		log.Warn("drain timeout: closing the connections still open", "open", left,
			"waited", time.Since(start).Round(time.Second).String())
		return
	}
	log.Info("drained: every connection ended", "waited", time.Since(start).Round(time.Second).String())
}

// Drain stops new connections and waits until none is open or ctx ends.
// It returns how many were still open.
func (g *Gate) Drain(ctx context.Context) int64 {
	g.once.Do(func() {
		close(g.closing)
		g.mu.Lock()
		for _, ln := range g.listeners {
			_ = ln.Close()
		}
		g.mu.Unlock()
	})
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for g.open.Load() > 0 {
		select {
		case <-ctx.Done():
			return g.open.Load()
		case <-t.C:
		}
	}
	return 0
}

type listener struct {
	net.Listener
	g *Gate
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		if l.g.Draining() {
			return nil, ErrDraining
		}
		return nil, err
	}
	if l.g.Draining() { // accepted as the listener was closing
		_ = c.Close()
		return nil, ErrDraining
	}
	return &conn{Conn: c, done: l.g.Track()}, nil
}

type conn struct {
	net.Conn
	done func()
}

func (c *conn) Close() error {
	c.done()
	return c.Conn.Close()
}
