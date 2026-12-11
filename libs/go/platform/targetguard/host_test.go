// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package targetguard

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRouteGateways(t *testing.T) {
	dir := t.TempDir()
	v4 := filepath.Join(dir, "route")
	v6 := filepath.Join(dir, "ipv6_route")
	if err := os.WriteFile(v4, []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"+
		"eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v6, []byte(
		"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fd000000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n"+
			"00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth1\n"+
			"fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := routeGateways(v4, v6)
	want := []netip.Addr{netip.MustParseAddr("172.18.0.1"), netip.MustParseAddr("fd00::1")}
	if !slices.Equal(got, want) {
		t.Fatalf("gateways %v, want %v", got, want)
	}
	if len(routeGateways(filepath.Join(dir, "none"), filepath.Join(dir, "none6"))) != 0 {
		t.Error("gateways without routing tables")
	}
}

// The gateway's own addresses and its container host (PT5-NET-01).
func TestDenyHost(t *testing.T) {
	g, err := New(Settings{Host: []netip.Addr{netip.MustParseAddr("172.18.0.1"), netip.MustParseAddr("172.18.0.9")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"172.18.0.1", "172.18.0.9", "::ffff:172.18.0.9"} {
		if !errors.Is(g.Check(h), ErrDenied) {
			t.Errorf("%s accepted", h)
		}
	}
	if err := g.Check("172.18.0.10"); err != nil {
		t.Error(err)
	}

	defer installed.Store(nil)
	cfg := &fakeConfig{m: map[string]string{}}
	if g := Setup(cfg, nil); len(g.prefixes) != 0 {
		t.Errorf("host addresses refused without BASTION_TARGET_DENY_HOST: %v", g.Denied())
	}
	cfg.m["TARGET_DENY_HOST"] = "true"
	g = Setup(cfg, nil)
	for _, ip := range hostAddresses() {
		if !errors.Is(g.CheckIP(ip), ErrDenied) {
			t.Errorf("own or host address %s accepted", ip)
		}
	}
}
