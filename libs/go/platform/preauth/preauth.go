// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package preauth limits, per source, the connections a gateway holds
// before they sign in (external tests of 2026-12-10, B2 and C4): each one
// costs a handshake and a socket, and a single source opening them as
// fast as it can, or holding thousands of them open, took the CPU or the
// sockets of the gateway. A source is an IPv4 address or an IPv6 /64.
//
// Refusals are logged once per source and minute with their count (C1):
// one line per refused connection would let a flood fill the log disk.
package preauth

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Defaults of a zero Limiter.
const (
	// PerSource is how many connections of one source may be signing in
	// at once.
	PerSource = 10
	// Rate and Burst bound how fast one source opens them.
	Rate  = 20 // per second
	Burst = 40
	// Sources bounds the table: past it, a new source waits for room like
	// a full one (the sources already there keep their place).
	Sources = 100_000
	// LogEvery is the period of the refusal lines of a source.
	LogEvery = time.Minute
)

type entry struct {
	open   int
	tokens float64
	at     time.Time
	// refused counts the refusals not logged yet, since loggedAt.
	refused  int
	loggedAt time.Time
}

// Limiter counts the connections of each source until they sign in. The
// zero value is ready, with the defaults above; PerSource, Rate and Burst
// may be set before first use.
type Limiter struct {
	PerSource int
	Rate      float64
	Burst     float64
	// Now replaces the clock in tests.
	Now func() time.Time

	mu sync.Mutex
	m  map[string]*entry
	// full counts the refusals of sources the table had no room for.
	full entry
}

// SourceKey is the source a client address counts against: the address
// for IPv4, its /64 for IPv6; the text itself when it is not an address.
func SourceKey(client string) string {
	ip, err := netip.ParseAddr(client)
	if err != nil {
		return client
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String()
	}
	p, _ := ip.WithZone("").Prefix(64)
	return p.String()
}

func (l *Limiter) limits() (int, float64, float64) {
	per, rate, burst := l.PerSource, l.Rate, l.Burst
	if per <= 0 {
		per = PerSource
	}
	if rate <= 0 {
		rate = Rate
	}
	if burst <= 0 {
		burst = Burst
	}
	return per, rate, burst
}

// Acquire counts a new connection of client, or reports false when its
// source has too many signing in or opens them too fast. Each true is
// followed by one Release. On a refusal, log is the number of refusals to
// log now for that source (this one included), 0 when its line for the
// period was already written.
func (l *Limiter) Acquire(client string) (ok bool, log int) {
	key := SourceKey(client)
	per, rate, burst := l.limits()
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.Now != nil {
		now = l.Now()
	}
	if l.m == nil {
		l.m = map[string]*entry{}
	}
	e := l.m[key]
	if e == nil {
		if len(l.m) >= Sources {
			l.sweep(now, rate, burst)
			if len(l.m) >= Sources {
				return false, l.full.refuse(now)
			}
		}
		e = &entry{tokens: burst, at: now}
		l.m[key] = e
	}
	e.tokens = min(burst, e.tokens+now.Sub(e.at).Seconds()*rate)
	e.at = now
	if e.open >= per || e.tokens < 1 {
		return false, e.refuse(now)
	}
	e.tokens--
	e.open++
	return true, 0
}

// refuse counts a refusal and returns how many to log now: all those not
// logged yet once a period has passed since the last line, else 0.
func (e *entry) refuse(now time.Time) int {
	e.refused++
	if !e.loggedAt.IsZero() && now.Sub(e.loggedAt) < LogEvery {
		return 0
	}
	n := e.refused
	e.refused, e.loggedAt = 0, now
	return n
}

// Release ends the count of a connection Acquire let through.
func (l *Limiter) Release(client string) {
	key := SourceKey(client)
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.m[key]; e != nil && e.open > 0 {
		e.open--
	}
}

// sweep drops the sources with nothing in progress, a full bucket and no
// refusal line in the current period.
func (l *Limiter) sweep(now time.Time, rate, burst float64) {
	for k, e := range l.m {
		if e.open == 0 && e.tokens+now.Sub(e.at).Seconds()*rate >= burst && now.Sub(e.loggedAt) >= LogEvery {
			delete(l.m, k)
		}
	}
}

// Listener returns ln limited by l: a connection whose source is over the
// limits is closed at once (logged as what, e.g. "postgresql"). An
// accepted connection counts until Done is called with it, or it is
// closed; with untilDeadline, also until the server clears its deadline
// (SetDeadline with the zero time), which the database servers do once
// the client has signed in.
func Listener(ln net.Listener, l *Limiter, log *slog.Logger, what string, untilDeadline bool) net.Listener {
	return &listener{Listener: ln, l: l, log: log, what: what, untilDeadline: untilDeadline}
}

type listener struct {
	net.Listener
	l             *Limiter
	log           *slog.Logger
	what          string
	untilDeadline bool
}

func (ln *listener) Accept() (net.Conn, error) {
	for {
		c, err := ln.Listener.Accept()
		if err != nil {
			return nil, err
		}
		client := clientAddress(c.RemoteAddr())
		ok, n := ln.l.Acquire(client)
		if ok {
			return &Conn{Conn: c, l: ln.l, client: client, untilDeadline: ln.untilDeadline}, nil
		}
		_ = c.Close()
		if n > 0 && ln.log != nil {
			ln.log.LogAttrs(context.Background(), slog.LevelInfo, ln.what+" connections refused: too many from this source before sign-in",
				slog.String("client_address", client), slog.Int("refused", n))
		}
	}
}

func clientAddress(a net.Addr) string {
	if ap, err := netip.ParseAddrPort(a.String()); err == nil {
		return ap.Addr().Unmap().String()
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}

// Conn is a connection Listener accepted.
type Conn struct {
	net.Conn
	l             *Limiter
	client        string
	untilDeadline bool
	once          sync.Once
}

func (c *Conn) done() { c.once.Do(func() { c.l.Release(c.client) }) }

// Close releases the connection's count and closes it.
func (c *Conn) Close() error {
	c.done()
	return c.Conn.Close()
}

// SetDeadline releases the count when the deadline is cleared and the
// listener was made with untilDeadline.
func (c *Conn) SetDeadline(t time.Time) error {
	if t.IsZero() && c.untilDeadline {
		c.done()
	}
	return c.Conn.SetDeadline(t)
}

// Done releases the count of c, or of the connection it wraps (a TLS
// connection), when Listener accepted it: the client has signed in.
// Other connections are left alone.
func Done(c net.Conn) {
	for c != nil {
		switch v := c.(type) {
		case *Conn:
			v.done()
			return
		case interface{ NetConn() net.Conn }:
			c = v.NetConn()
		default:
			return
		}
	}
}
