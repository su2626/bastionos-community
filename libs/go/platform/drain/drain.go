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
//
// A gateway that stepped down (its machine went on standby) drains the
// same way, and may serve again before the end (ADR-0149): Resume, then
// Serve opens its listeners again.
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
	open atomic.Int64

	mu        sync.Mutex
	draining  bool
	closing   chan struct{} // closed when the gate drains
	resumed   chan struct{} // closed at the next Resume
	listeners []*listener
}

// New returns a gate that is not draining.
func New() *Gate { return &Gate{closing: make(chan struct{}), resumed: make(chan struct{})} }

// Closing is closed when the gate starts draining. After Resume, it is
// another channel: ask again.
func (g *Gate) Closing() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closing
}

// Draining reports whether the gate has started draining.
func (g *Gate) Draining() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.draining
}

// Resume ends draining: new connections are taken again, on the listeners
// Serve opens again (ADR-0149). What was open stays counted. Nothing when
// the gate is not draining.
func (g *Gate) Resume() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.draining {
		return
	}
	g.draining = false
	g.closing = make(chan struct{})
	close(g.resumed)
	g.resumed = make(chan struct{})
	g.listeners = nil
}

// Serve runs serve on ln until ctx ends, and again on a listener reopen
// opens each time the gate resumes after draining: a gateway that stepped
// down and becomes active again takes connections again, while the
// connections the drained listener took go on. serve gets ln as it is:
// wrap it with Listener to count its connections. It returns serve's
// error, when serve fails other than by draining, or reopen's.
func (g *Gate) Serve(ctx context.Context, ln net.Listener, reopen func() (net.Listener, error),
	serve func(ctx context.Context, ln net.Listener) error) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	failed := make(chan error, 1)
	for {
		g.mu.Lock()
		resumed := g.resumed
		g.mu.Unlock()
		wg.Go(func() {
			if err := serve(ctx, ln); err != nil && ctx.Err() == nil && !errors.Is(err, ErrDraining) {
				select {
				case failed <- err:
				default:
				}
			}
		})
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return err
		case <-resumed:
		}
		_ = ln.Close() // closed when the gate drained; serve may not know it
		var err error
		if ln, err = reopen(); err != nil {
			return err
		}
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
	l := &listener{Listener: ln, g: g}
	g.mu.Lock()
	g.listeners = append(g.listeners, l)
	draining := g.draining
	g.mu.Unlock()
	if draining {
		l.drained.Store(true)
		_ = ln.Close()
	}
	return l
}

// Run is Drain with the service's log: what was open, then how it ended.
// It is what a gateway registers with app.App.OnDrain.
func (g *Gate) Run(ctx context.Context, log *slog.Logger) {
	log.Info("draining: no new connection, waiting for the open ones to end", "open", g.Open())
	start := time.Now()
	left := g.Drain(ctx)
	if left > 0 && !g.Draining() {
		log.Info("drain ended: serving again", "open", left)
		return
	}
	if left > 0 {
		log.Warn("drain timeout: closing the connections still open", "open", left,
			"waited", time.Since(start).Round(time.Second).String())
		return
	}
	log.Info("drained: every connection ended", "waited", time.Since(start).Round(time.Second).String())
}

// Drain stops new connections and waits until none is open, ctx ends or
// the gate resumes. It returns how many were still open.
func (g *Gate) Drain(ctx context.Context) int64 {
	g.mu.Lock()
	if !g.draining {
		g.draining = true
		close(g.closing)
		for _, l := range g.listeners {
			l.drained.Store(true)
			_ = l.Close()
		}
	}
	g.mu.Unlock()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for g.open.Load() > 0 {
		select {
		case <-ctx.Done():
			return g.open.Load()
		case <-t.C:
		}
		if !g.Draining() { // resumed
			return g.open.Load()
		}
	}
	return 0
}

type listener struct {
	net.Listener
	g       *Gate
	drained atomic.Bool // closed by the gate: it ends with ErrDraining
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		if l.drained.Load() {
			return nil, ErrDraining
		}
		return nil, err
	}
	if l.drained.Load() { // accepted as the listener was closing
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
