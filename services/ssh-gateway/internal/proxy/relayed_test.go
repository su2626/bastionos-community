// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A user who came through a relay (ADR-0043) signs in with the relay and
// the address the Enterprise build's entry listener named, and the control
// plane decides.
func TestServeRelayed(t *testing.T) {
	hk := signer(t)
	cp := &fakeCP{ended: make(chan string, 10)}
	s := &Server{CP: cp, Vault: &fakeVault{used: map[string]bool{}}, HostKey: hk,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), DialTimeout: 5 * time.Second}
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	// What the entry listener does once it read the relay and the address.
	hellos := make(chan [2]string, 4)
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		defer wg.Wait()
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			h := <-hellos
			wg.Go(func() { s.ServeRelayed(ctx, nc, h[1], h[0]) })
		}
	}()
	go func() { <-ctx.Done(); _ = ln.Close() }()
	t.Cleanup(func() { cancel(); <-done })

	dial := func(relay, client string) net.Conn {
		t.Helper()
		hellos <- [2]string{relay, client}
		c, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	nc := dial("relay-1", "203.0.113.9")
	var shown strings.Builder
	cc, _, _, err := ssh.NewClientConn(nc, "entry", &ssh.ClientConfig{User: "alice#root@web-01",
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, instruction string, qs []string, _ []bool) ([]string, error) {
			shown.WriteString(instruction)
			out := make([]string, len(qs))
			for i := range qs {
				out[i] = "alice-pw"
			}
			return out, nil
		})},
		HostKeyCallback: ssh.FixedHostKey(hk.PublicKey()), Timeout: 5 * time.Second})
	if err == nil {
		_ = cc.Close()
		t.Fatal("signed in through a relay")
	}
	_ = nc.Close()
	if calls := cp.Calls(); !strings.Contains(calls, "login:alice@203.0.113.9 via relay-1") {
		t.Fatalf("calls: %s", calls)
	}
	if !strings.Contains(shown.String(), msgRelay) {
		t.Fatalf("shown: %q", shown.String())
	}

	// Through a relay the control plane accepts, the connection is asked
	// for through that relay too.
	cp.relayOK = "relay-2"
	nc = dial("relay-2", "203.0.113.9")
	cc, _, _, err = ssh.NewClientConn(nc, "entry", &ssh.ClientConfig{User: "alice#nobody@web-01",
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			out := make([]string, len(qs))
			for i, q := range qs {
				out[i] = "alice-pw"
				if strings.Contains(q, "code") {
					out[i] = "123456"
				}
			}
			return out, nil
		})},
		HostKeyCallback: ssh.FixedHostKey(hk.PublicKey()), Timeout: 5 * time.Second})
	if err == nil {
		_ = cc.Close()
		t.Fatal("signed in to a target the control plane refused")
	}
	_ = nc.Close()
	if calls := cp.Calls(); !strings.Contains(calls, "login:alice@203.0.113.9 via relay-2,mfa,authorize:nobody@web-01 via relay-2") {
		t.Fatalf("calls: %s", calls)
	}

}
