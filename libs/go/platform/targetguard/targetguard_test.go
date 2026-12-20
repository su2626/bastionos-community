// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package targetguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckHost(t *testing.T) {
	refused := []string{
		"127.0.0.1", "127.8.9.10", "::1", "0.0.0.0", "::", "169.254.169.254", "169.254.0.1", "fe80::1",
		"224.0.0.1", "239.1.2.3", "ff02::1", "ff05::2",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0", "::ffff:224.0.0.1",
		"[::1]", "localhost", "LOCALHOST", "localhost.", "db.localhost", "a.b.Localhost.",
	}
	for _, a := range refused {
		err := CheckHost(a)
		if !errors.Is(err, ErrDenied) {
			t.Errorf("CheckHost(%q) = %v, want a refusal", a, err)
		}
	}
	allowed := []string{
		// Private ranges are what a bastion reaches.
		"10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.1", "192.168.1.10", "100.64.0.1",
		"fd00::1", "fc00:1234::5", "::ffff:10.0.0.1",
		"8.8.8.8", "2001:db8::1", "web-01", "db.internal.example.com", "localhost.example.com", "notlocalhost",
		// Names of the stack are refused by the gateways, which know them.
		"openbao",
	}
	for _, a := range allowed {
		if err := CheckHost(a); err != nil {
			t.Errorf("CheckHost(%q) = %v, want accepted", a, err)
		}
	}
}

func newGuard(t *testing.T, s Settings, names map[string][]string) *Guard {
	t.Helper()
	g, err := New(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	g.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range names[host] {
			out = append(out, netip.MustParseAddr(a))
		}
		if len(out) == 0 {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return out, nil
	}
	return g
}

func TestGuardCheck(t *testing.T) {
	g := newGuard(t, Settings{
		Internal: map[string][]string{
			"the BastionOS control plane":  {"http://controlplane:8080", "https://controlplane:8443/"},
			"the BastionOS secret store":   {"http://openbao:8200"},
			"the BastionOS object storage": {"http://10.9.0.7:8333"},
			"a BastionOS service (nats)":   {"nats:4222"},
			"skipped":                      {"", "://"},
		},
		Deny: []string{"valkey", "postgres", "10.20.0.0/16", "192.0.2.9", "fd12::/64", "::ffff:198.51.100.0/120"},
	}, map[string][]string{
		"controlplane": {"172.18.0.5"},
		"openbao":      {"172.18.0.6", "fd00:18::6"},
		"nats":         {"172.18.0.7"},
		"valkey":       {"172.18.0.8"},
	})
	g.resolve()
	cases := []struct {
		host   string
		denied bool
	}{
		{"127.0.0.1", true}, {"::1", true}, {"0.0.0.0", true}, {"::", true},
		{"169.254.169.254", true}, {"fe80::1", true}, {"224.0.0.251", true}, {"ff02::fb", true},
		{"::ffff:127.0.0.1", true}, {"::ffff:169.254.169.254", true},
		{"localhost", true}, {"x.localhost", true},
		// The stack, by name and by address.
		{"controlplane", true}, {"ControlPlane.", true}, {"openbao", true}, {"nats", true}, {"valkey", true}, {"postgres", true},
		{"172.18.0.5", true}, {"172.18.0.6", true}, {"fd00:18::6", true}, {"172.18.0.7", true}, {"172.18.0.8", true},
		{"::ffff:172.18.0.5", true}, {"10.9.0.7", true},
		// The operator's list.
		{"10.20.3.4", true}, {"192.0.2.9", true}, {"fd12::9", true}, {"198.51.100.20", true},
		// Targets: private ranges, neighbours of the stack, public hosts.
		{"172.18.0.9", false}, {"10.0.0.1", false}, {"10.21.0.1", false}, {"192.168.1.1", false}, {"192.0.2.10", false},
		{"fd00::1", false}, {"fd13::1", false}, {"8.8.8.8", false}, {"ssh-target", false}, {"pg-target", false}, {"198.51.101.1", false},
	}
	for _, c := range cases {
		err := g.Check(c.host)
		if c.denied != errors.Is(err, ErrDenied) {
			t.Errorf("Check(%q) = %v, denied wanted: %v", c.host, err, c.denied)
		}
	}
	if err := g.Check("172.18.0.5"); err == nil || !strings.Contains(err.Error(), "the BastionOS control plane") {
		t.Errorf("refusal does not name the service: %v", err)
	}
	if got := Reason(g.Check("127.0.0.1"), "x"); got != ReasonDenied {
		t.Errorf("Reason = %q", got)
	}
	if got := Reason(errors.New("connection refused"), "server_unreachable"); got != "server_unreachable" {
		t.Errorf("Reason = %q", got)
	}
}

func TestDenyRejectsNonsense(t *testing.T) {
	for _, bad := range []string{"", " ", "a b", "10.0.0.0/33", "http://"} {
		if _, err := New(Settings{Deny: []string{bad}}, nil); err == nil {
			t.Errorf("Deny %q accepted", bad)
		}
	}
}

// listen serves one greeting on the loopback.
func listen(t *testing.T) string {
	t.Helper()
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
			_, _ = c.Write([]byte("hi"))
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}

func TestDialLoopback(t *testing.T) {
	addr := listen(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Refused by default.
	g := &Guard{}
	c, err := g.DialContext(ctx, "tcp", addr)
	if c != nil {
		_ = c.Close()
	}
	var de *DeniedError
	if !errors.As(err, &de) || !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("dial %s: %v, want a loopback refusal", addr, err)
	}
	// Allowed for tests and development.
	g = &Guard{AllowLoopback: true}
	c, err = g.DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("dial with loopback allowed: %v", err)
	}
	_ = c.Close()
	// The process default before any setup is the tests' one.
	c, err = DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("default dial: %v", err)
	}
	_ = c.Close()
	Install(&Guard{})
	defer installed.Store(nil)
	if _, err = DialContext(ctx, "tcp", addr); !errors.Is(err, ErrDenied) {
		t.Fatalf("installed guard: %v", err)
	}
}

// A name that resolves to a refused address is refused on the address
// the socket connects to, whatever an earlier resolution said.
func TestDialResolvedName(t *testing.T) {
	addr := listen(t)
	_, port, _ := net.SplitHostPort(addr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g := &Guard{}
	// "localhost" by name.
	if _, err := g.DialContext(ctx, "tcp", net.JoinHostPort("localhost", port)); !errors.Is(err, ErrDenied) {
		t.Fatalf("localhost: %v", err)
	}
	// IP literals of every refused class, mapped forms included.
	for _, a := range []string{"169.254.169.254:80", "[fe80::1]:22", "0.0.0.0:" + port, "[::]:" + port, "224.0.0.1:53", "[::ffff:127.0.0.1]:" + port} {
		c, err := g.DialContext(ctx, "tcp", a)
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(err, ErrDenied) {
			t.Errorf("dial %s: %v, want a refusal", a, err)
		}
	}
}

// An internal service found by address after resolution: the dial of its
// address is refused though the address is a private one.
func TestDialInternalService(t *testing.T) {
	addr := listen(t)
	_, port, _ := net.SplitHostPort(addr)
	g := newGuard(t, Settings{AllowLoopback: false, Internal: map[string][]string{"the BastionOS secret store": {"http://openbao:8200"}}},
		map[string][]string{"openbao": {"10.77.0.2"}})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := g.DialContext(ctx, "tcp", "10.77.0.2:"+port)
	if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "secret store") {
		t.Fatalf("dial: %v", err)
	}
	if _, err := g.DialContext(ctx, "tcp", "openbao:8200"); !errors.Is(err, ErrDenied) {
		t.Fatalf("dial by name: %v", err)
	}
}

type fakeConfig struct {
	m     map[string]string
	fails []string
}

func (f *fakeConfig) String(k, def string) string {
	if v, ok := f.m[k]; ok {
		return v
	}
	return def
}
func (f *fakeConfig) List(k string) []string {
	var out []string
	for _, x := range strings.Split(f.m[k], ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
func (f *fakeConfig) Bool(k string, def bool) bool {
	if v, ok := f.m[k]; ok {
		return v == "true"
	}
	return def
}
func (f *fakeConfig) Fail(format string, args ...any) { f.fails = append(f.fails, format) }

func TestSetup(t *testing.T) {
	defer installed.Store(nil)
	cfg := &fakeConfig{m: map[string]string{
		"CONTROLPLANE_URL":          "http://controlplane:8080",
		"CONTROLPLANE_INTERNAL_URL": "https://controlplane:8443",
		"OPENBAO_ADDR":              "http://openbao:8200",
		"S3_ENDPOINT":               "http://seaweedfs:8333",
		"DEPENDENCIES":              "nats=nats:4222",
		"SSH_GUACD_ADDR":            "127.0.0.1:4822",
		"TARGET_DENY":               "postgres, valkey, 10.50.0.0/24",
	}}
	g := Setup(cfg, nil)
	if len(cfg.fails) != 0 {
		t.Fatal(cfg.fails)
	}
	if Default() != g || g.AllowLoopback {
		t.Fatal("guard not installed, or loopback allowed by default")
	}
	for _, h := range []string{"controlplane", "openbao", "seaweedfs", "nats", "postgres", "valkey", "10.50.0.9", "127.0.0.1"} {
		if !errors.Is(g.Check(h), ErrDenied) {
			t.Errorf("%s accepted", h)
		}
	}
	// Before the names of the stack are resolved, nothing is let through.
	if !errors.Is(g.Check("10.51.0.9"), ErrDenied) {
		t.Error("a target is accepted before the denied names are resolved")
	}
	g.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("172.18.0.5")}, nil
	}
	g.resolve()
	if err := g.Check("10.51.0.9"); err != nil {
		t.Error(err)
	}
	cfg.m["TARGET_DENY"] = "not a host"
	cfg.m["TARGET_ALLOW_LOOPBACK"] = "true"
	g = Setup(cfg, nil)
	if len(cfg.fails) != 1 {
		t.Fatalf("fails: %v", cfg.fails)
	}
	// A configuration refused never leaves the process without a guard.
	if !errors.Is(g.Check("controlplane"), ErrDenied) || g.AllowLoopback {
		t.Error("fallback guard is weaker than the configured one")
	}
}

// A first resolution that fails (resolver out of reach, or a dial whose
// context is already cancelled) must not count as "the service has no
// address": until the denied name resolved once, direct dials are
// refused, and the next dial resolves again.
func TestUnresolvedDeniedHostFailsClosed(t *testing.T) {
	addr := listen(t)
	_, port, _ := net.SplitHostPort(addr)
	g, err := New(Settings{Internal: map[string][]string{
		"the BastionOS secret store": {"http://openbao:8200"},
		"the BastionOS cache":        {"valkey:6379"},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The names are resolved together (one goroutine each).
	var down atomic.Bool
	down.Store(true)
	var lookups atomic.Int32
	g.Lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		lookups.Add(1)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if down.Load() {
			return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
		}
		return []netip.Addr{netip.MustParseAddr(map[string]string{"openbao": "10.77.0.2", "valkey": "10.77.0.3"}[host])}, nil
	}
	// The first dial comes with a cancelled context, while the resolver
	// is down.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if c, err := g.DialContext(cancelled, "tcp", "10.9.9.9:"+port); err == nil {
		_ = c.Close()
		t.Fatal("dial with a cancelled context succeeded")
	}
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	// Then another asset names the service by its IP address.
	for _, a := range []string{"10.77.0.2:" + port, "10.77.0.3:" + port, "10.1.2.3:" + port} {
		c, err := g.DialContext(ctx, "tcp", a)
		if c != nil {
			_ = c.Close()
		}
		if !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "could not be resolved") {
			t.Fatalf("dial %s with the denied hosts unresolved: %v", a, err)
		}
	}
	// The resolver answers again: the names are resolved at the next
	// dial, each with its own deadline, whatever the caller's context.
	down.Store(false)
	g.mu.Lock()
	for i := range g.hosts {
		g.hosts[i].tried = time.Now().Add(-2 * retry)
	}
	g.mu.Unlock()
	before := lookups.Load()
	if _, err := g.DialContext(cancelled, "tcp", "10.9.9.9:"+port); err == nil {
		t.Fatal("dial with a cancelled context succeeded")
	}
	if n := lookups.Load(); n != before+2 {
		t.Fatalf("lookups: %d, want %d", n, before+2)
	}
	for _, a := range []string{"10.77.0.2", "10.77.0.3"} {
		if err := g.Check(a); !errors.Is(err, ErrDenied) || !strings.Contains(err.Error(), "BastionOS") {
			t.Fatalf("Check(%s) = %v", a, err)
		}
	}
	if err := g.Check("10.1.2.3"); err != nil {
		t.Fatalf("a target is refused once the names resolved: %v", err)
	}
	// A later failure keeps the last good addresses.
	down.Store(true)
	g.mu.Lock()
	for i := range g.hosts {
		g.hosts[i].tried = time.Now().Add(-2 * refresh)
	}
	g.mu.Unlock()
	g.resolve()
	if err := g.Check("10.77.0.2"); !errors.Is(err, ErrDenied) {
		t.Fatalf("last good address forgotten: %v", err)
	}
	if err := g.Check("10.1.2.3"); err != nil {
		t.Fatal(err)
	}
}

// A denied name the resolver does not know has no address to refuse:
// it does not close the gateway.
func TestUnknownDeniedNameDoesNotBlock(t *testing.T) {
	g := newGuard(t, Settings{Deny: []string{"postgres"}}, nil)
	g.resolve()
	if err := g.Check("10.1.2.3"); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(g.Check("postgres"), ErrDenied) {
		t.Fatal("the name itself is accepted")
	}
}

// A client is told that BastionOS does not connect to the address, not
// that the database cannot be reached now (recette of 2026-12-10).
func TestMessageFor(t *testing.T) {
	refused := fmt.Errorf("dial: %w", &DeniedError{Address: "10.0.0.1", Why: "the BastionOS database"})
	if got := MessageFor(refused, "unreachable"); got != Message {
		t.Errorf("refusal: %q", got)
	}
	if got := MessageFor(errors.New("connection refused"), "unreachable"); got != "unreachable" {
		t.Errorf("other error: %q", got)
	}
}

// A PostgreSQL URL listing several hosts denies each (ADR-0146).
func TestDenyMultiHostURL(t *testing.T) {
	g := &Guard{}
	if err := g.Deny("postgres://bastionos@10.0.0.1:5432,10.0.0.2:5432,db-c:5432/bastionos?sslmode=verify-full", "the BastionOS database"); err != nil {
		t.Fatal(err)
	}
	if len(g.prefixes) != 2 || g.prefixes[0].prefix.String() != "10.0.0.1/32" || g.prefixes[1].prefix.String() != "10.0.0.2/32" {
		t.Fatalf("%+v", g.prefixes)
	}
	if len(g.hosts) != 1 || g.hosts[0].name != "db-c" {
		t.Fatalf("%+v", g.hosts)
	}
}
