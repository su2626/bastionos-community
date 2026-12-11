// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package preauth

import (
	"crypto/tls"
	"net"
	"strconv"
	"testing"
	"time"
)

func acquired(l *Limiter, client string) bool {
	ok, _ := l.Acquire(client)
	return ok
}

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":          "203.0.113.7",
		"::ffff:203.0.113.7":   "203.0.113.7",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::9": "2001:db8:1:2::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "not an address",
	} {
		if got := SourceKey(in); got != want {
			t.Errorf("SourceKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := &Limiter{Now: func() time.Time { return now }}
	for i := range PerSource {
		if !acquired(l, "2001:db8::1") {
			t.Fatalf("connection %d refused", i)
		}
	}
	if acquired(l, "2001:db8::ffff") {
		t.Fatal("same /64 over the limit accepted")
	}
	if !acquired(l, "198.51.100.4") {
		t.Fatal("another source refused")
	}
	l.Release("2001:db8::1")
	if !acquired(l, "2001:db8::2") {
		t.Fatal("released room not given back")
	}
	n := 0
	for acquired(l, "192.0.2.1") {
		l.Release("192.0.2.1")
		n++
	}
	if n != Burst {
		t.Fatalf("burst %d, want %d", n, Burst)
	}
	now = now.Add(time.Second)
	n = 0
	for acquired(l, "192.0.2.1") {
		l.Release("192.0.2.1")
		n++
	}
	if n != Rate {
		t.Fatalf("%d in the next second, want %d", n, Rate)
	}
	custom := &Limiter{PerSource: 32, Now: l.Now}
	for i := range 32 {
		if !acquired(custom, "192.0.2.50") {
			t.Fatalf("custom limit: %d refused", i)
		}
	}
	if acquired(custom, "192.0.2.50") {
		t.Fatal("custom limit not applied")
	}
}

func TestLimiterTableBound(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := &Limiter{Now: func() time.Time { return now }}
	for i := range Sources {
		key := "10." + strconv.Itoa(i>>16&255) + "." + strconv.Itoa(i>>8&255) + "." + strconv.Itoa(i&255)
		if !acquired(l, key) {
			t.Fatalf("source %d refused", i)
		}
	}
	if acquired(l, "192.0.2.200") {
		t.Fatal("new source accepted in a full table")
	}
	l.Release("10.0.0.0")
	now = now.Add(time.Minute)
	if !acquired(l, "192.0.2.200") {
		t.Fatal("swept room not given")
	}
}

func TestRefusalLog(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	l := &Limiter{Now: func() time.Time { return now }}
	for range PerSource {
		acquired(l, "192.0.2.9")
	}
	lines, refused := 0, 0
	for range 1000 {
		ok, n := l.Acquire("192.0.2.9")
		if ok {
			t.Fatal("over the limit accepted")
		}
		if n > 0 {
			lines++
			refused += n
		}
	}
	if lines != 1 || refused != 1 {
		t.Fatalf("first period: %d lines for %d refusals", lines, refused)
	}
	now = now.Add(LogEvery)
	if ok, n := l.Acquire("192.0.2.9"); ok || n != 1000 {
		t.Fatalf("next period: ok %v, %d logged, want 1000", ok, n)
	}
}

// The listener closes connections over the limit and releases a count on
// a cleared deadline (database servers), on Done through TLS (RDP), or on
// close.
func TestListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inner.Close() }()
	l := &Limiter{PerSource: 2}
	ln := Listener(inner, l, nil, "test", true)
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	recv := func() net.Conn {
		select {
		case c := <-accepted:
			return c
		case <-time.After(2 * time.Second):
			return nil
		}
	}
	c1, c2, c3 := dial(), dial(), dial()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()
	defer func() { _ = c3.Close() }()
	s1, s2 := recv(), recv()
	if s1 == nil || s2 == nil {
		t.Fatal("first two not accepted")
	}
	if s := recv(); s != nil {
		t.Fatal("third accepted over the limit")
	}
	// The first signs in (deadline cleared): room for one more.
	_ = s1.SetDeadline(time.Time{})
	c4 := dial()
	defer func() { _ = c4.Close() }()
	s4 := recv()
	if s4 == nil {
		t.Fatal("room of a signed-in connection not given back")
	}
	// Done through a TLS wrapper releases too.
	Done(tls.Server(s2, &tls.Config{}))
	c5 := dial()
	defer func() { _ = c5.Close() }()
	if recv() == nil {
		t.Fatal("Done through TLS did not release")
	}
	// Closing releases, and a connection already released counts once.
	_ = s1.Close()
	_ = s4.Close()
	_ = s4.SetDeadline(time.Time{})
	if ok, _ := l.Acquire("127.0.0.1"); !ok {
		t.Fatal("close did not release")
	}
	if ok, _ := l.Acquire("127.0.0.1"); ok {
		t.Fatal("a connection was released twice")
	}
}
