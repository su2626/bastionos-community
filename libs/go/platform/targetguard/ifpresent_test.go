// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package targetguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// The services that may not run (premium modules, audit services) are
// refused while they run, and hold nothing back when they do not.
func TestDenyIfPresent(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	g := &Guard{}
	g.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		mu.Lock()
		asked = append(asked, host)
		mu.Unlock()
		switch host {
		case "access-workflow.":
			return []netip.Addr{netip.MustParseAddr("172.18.0.20")}, nil
		case "loki.":
			return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	for _, n := range []string{"access-workflow", "loki", "relay-entry"} {
		if err := g.DenyIfPresent(n, "a BastionOS service ("+n+")"); err != nil {
			t.Fatal(err)
		}
	}
	g.resolve()
	// Resolved as absolute names: no search domain of the host applies.
	for _, h := range asked {
		if h[len(h)-1] != '.' {
			t.Errorf("looked up %q, want an absolute name", h)
		}
	}
	if err := g.CheckIP(netip.MustParseAddr("172.18.0.20")); !errors.Is(err, ErrDenied) {
		t.Errorf("address of a running module: %v, want a refusal", err)
	}
	// loki's resolver fails: other targets are still reachable.
	if err := g.CheckIP(netip.MustParseAddr("10.1.2.3")); err != nil {
		t.Errorf("a target while an optional service does not resolve: %v", err)
	}
	for _, n := range []string{"access-workflow", "LOKI", "relay-entry."} {
		if err := g.Check(n); !errors.Is(err, ErrDenied) {
			t.Errorf("Check(%q) = %v, want a refusal by name", n, err)
		}
	}
}

// An IP address or a CIDR given as optional is refused like Deny's.
func TestDenyIfPresentAddress(t *testing.T) {
	g := &Guard{}
	for _, e := range []string{"10.9.0.0/24", "192.0.2.7", "https://192.0.2.8:8443"} {
		if err := g.DenyIfPresent(e, "x"); err != nil {
			t.Fatalf("%s: %v", e, err)
		}
	}
	for _, a := range []string{"10.9.0.1", "192.0.2.7", "192.0.2.8"} {
		if err := g.CheckIP(netip.MustParseAddr(a)); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v, want a refusal", a, err)
		}
	}
}

// The names are resolved together: a resolver that never answers costs
// one deadline per refresh, not one per name.
func TestResolveTogether(t *testing.T) {
	g := &Guard{}
	g.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		_ = g.DenyIfPresent(n, n)
	}
	start := time.Now()
	g.resolve()
	if d := time.Since(start); d > lookupTimeout+time.Second {
		t.Errorf("resolve took %s for 6 silent names, want about %s", d, lookupTimeout)
	}
	if err := g.CheckIP(netip.MustParseAddr("10.1.2.3")); err != nil {
		t.Errorf("silent optional names held a target back: %v", err)
	}
}

func TestSetupIfPresent(t *testing.T) {
	defer installed.Store(nil)
	cfg := &fakeConfig{m: map[string]string{"TARGET_DENY_IF_PRESENT": "compliance-center, tls"}}
	g := Setup(cfg, nil)
	if len(cfg.fails) != 0 {
		t.Fatal(cfg.fails)
	}
	if err := g.Check("compliance-center"); !errors.Is(err, ErrDenied) {
		t.Errorf("Check(compliance-center) = %v, want a refusal", err)
	}
}

// What a gateway learns while it runs (the recordings' storage chosen in
// the console, ADR-0166) is refused by name and by address, replaced by the
// next answer, and holds nothing back.
func TestSetLearned(t *testing.T) {
	g := &Guard{}
	g.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "s3.corp.example." {
			return []netip.Addr{netip.MustParseAddr("10.9.9.9")}, nil
		}
		return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	refused := func(ip string) bool {
		g.resolve()
		return errors.Is(g.CheckIP(netip.MustParseAddr(ip)), ErrDenied)
	}
	g.SetLearned("the storage", "https://S3.corp.example:9000", "https://10.8.8.8", "https://silent.example")
	if !refused("10.9.9.9") || !refused("10.8.8.8") || refused("10.1.2.3") || !errors.Is(g.Check("s3.corp.example."), ErrDenied) {
		t.Error("the storage is not refused, or another target is")
	}
	g.SetLearned("the storage", "")
	if refused("10.9.9.9") || refused("10.8.8.8") || g.Check("s3.corp.example") != nil {
		t.Error("a former storage is still refused")
	}
}
