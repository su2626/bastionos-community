// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// A server that accepts the connection and then says nothing cannot hold a
// login past its deadline: not in the TLS handshake, StartTLS or the bind.
func TestDialRespectsTheDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	for _, d := range []Directory{
		{URL: "ldap://" + ln.Addr().String(), StartTLS: true, BindDN: "cn=admin"},
		{URL: "ldaps://" + ln.Addr().String(), BindDN: "cn=admin"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		start := time.Now()
		src, err := DialLDAP(ctx, d, "secret")
		cancel()
		if err == nil {
			_ = src.Close()
			t.Fatalf("%s: dial succeeded", d.URL)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s: took %s", d.URL, took)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Logf("%s: %v", d.URL, err)
		}
	}
}

// A first server that refuses connections, then one that is down, lead to
// the next one; the bind failure there is the directory's answer, and no
// server after it is tried.
func TestDialFallsBackToTheNextServer(t *testing.T) {
	dead := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}
	// A server that answers TLS with garbage: the TLS handshake fails.
	garbage, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = garbage.Close() })
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := garbage.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			_ = c.Close()
		}
	}()
	last, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = last.Close() })
	reached := make(chan struct{}, 4)
	go func() {
		for {
			c, err := last.Accept()
			if err != nil {
				return
			}
			reached <- struct{}{}
			_ = c.Close()
		}
	}()
	d := Directory{URL: "ldaps://" + dead(), BindDN: "cn=admin",
		FallbackURLs: []string{"ldaps://" + garbage.Addr().String(), "ldaps://" + last.Addr().String()}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	src, err := DialLDAP(ctx, d, "secret")
	if err == nil {
		_ = src.Close()
		t.Fatal("dial succeeded")
	}
	if len(accepted) != 1 || len(reached) != 1 {
		t.Fatalf("servers reached: garbage %d, last %d (%v)", len(accepted), len(reached), err)
	}
	if !failover(err) {
		t.Fatalf("last error = %v", err)
	}
}

func TestFailoverStopsAtTheDirectorysAnswer(t *testing.T) {
	for code, want := range map[string]bool{"UNREACHABLE": true, "TLS_FAILED": true, "BIND_FAILED": false, "SEARCH_FAILED": false} {
		if got := failover(fail(code, "x")); got != want {
			t.Errorf("%s: failover = %v", code, got)
		}
	}
	if failover(context.Canceled) || failover(ErrInvalid) {
		t.Error("failover on a non-directory error")
	}
}

// A first server that accepts and then stalls takes only its share of the
// deadline: the second one is still tried.
func TestDialStalledServerLeavesTimeForTheNext(t *testing.T) {
	stall, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stall.Close() })
	go func() {
		for {
			c, err := stall.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	next, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = next.Close() })
	reached := make(chan struct{}, 1)
	go func() {
		c, err := next.Accept()
		if err != nil {
			return
		}
		reached <- struct{}{}
		_ = c.Close()
	}()
	d := Directory{URL: "ldaps://" + stall.Addr().String(), BindDN: "cn=admin",
		FallbackURLs: []string{"ldaps://" + next.Addr().String()}}
	ctx, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer cancel()
	if src, err := DialLDAP(ctx, d, "secret"); err == nil {
		_ = src.Close()
		t.Fatal("dial succeeded")
	}
	select {
	case <-reached:
	default:
		t.Fatal("the second server was never tried")
	}
}
