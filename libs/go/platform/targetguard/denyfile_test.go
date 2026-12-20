// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package targetguard

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDenyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "target-deny")
	g, err := New(Settings{DenyFile: path}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.10")
	// No file yet: high availability not set up, nothing refused.
	if err := g.CheckIP(ip); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# virtual IP and hosts\n192.0.2.10\n192.0.2.11 # a\nnonsense\n198.51.100.0/30\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.file.checked = time.Time{}
	g.mu.Unlock()
	for _, a := range []string{"192.0.2.10", "192.0.2.11", "198.51.100.2"} {
		if !errors.Is(g.CheckIP(netip.MustParseAddr(a)), ErrDenied) {
			t.Errorf("%s accepted", a)
		}
	}
	if err := g.CheckIP(netip.MustParseAddr("192.0.2.12")); err != nil {
		t.Error(err)
	}
	// Removed: the virtual IP was cleared, nothing refused any more.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	g.file.checked = time.Time{}
	g.mu.Unlock()
	if err := g.CheckIP(ip); err != nil {
		t.Error(err)
	}
}

func TestSetupHANodes(t *testing.T) {
	defer installed.Store(nil)
	cfg := &fakeConfig{m: map[string]string{
		"HA_NODES":   "a=192.0.2.11,b=192.0.2.12,w=192.0.2.13",
		"HA_WITNESS": "w=192.0.2.13",
	}}
	g := Setup(cfg, nil)
	if len(cfg.fails) != 0 {
		t.Fatal(cfg.fails)
	}
	for _, h := range []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		if !errors.Is(g.Check(h), ErrDenied) {
			t.Errorf("%s accepted", h)
		}
	}
	if err := g.Check("192.0.2.14"); err != nil {
		t.Error(err)
	}
}
