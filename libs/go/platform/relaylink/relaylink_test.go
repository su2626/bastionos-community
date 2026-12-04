// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package relaylink

import "testing"

func TestOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":        "203.0.113.7",
		"::ffff:203.0.113.7": "203.0.113.7",
		"2001:db8::1":        "2001:db8::1",
	} {
		if o, ok := ParseOrigin(Origin{Address: in}.Marshal()); !ok || o.Address != want {
			t.Errorf("%s: %q, %v", in, o.Address, ok)
		}
	}
	for _, bad := range []string{"", "central", "10.0.0.1:22", "10.0.0.1\n", "10.0.0.1 x"} {
		if _, ok := ParseOrigin(Origin{Address: bad}.Marshal()); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, ok := ParseOrigin(nil); ok {
		t.Error("no data accepted")
	}
}

func TestHello(t *testing.T) {
	line := HelloLine("0193-relay", "203.0.113.7")
	id, addr, ok := ParseHello(line[:len(line)-1])
	if !ok || id != "0193-relay" || addr != "203.0.113.7" {
		t.Fatalf("%q, %q, %v", id, addr, ok)
	}
	for _, bad := range []string{
		"", "BASTION-ENTRY/1 ", "BASTION-ENTRY/1 r1", "BASTION-ENTRY/1 r1 host", "BASTION-ENTRY/1  203.0.113.7",
		"BASTION-ENTRY/2 r1 203.0.113.7", "BASTION-ENTRY/1 r1 203.0.113.7 extra", "BASTION-CONNECTOR/1 r1 203.0.113.7",
	} {
		if _, _, ok := ParseHello(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A zone is free text after an address, and a relay ID is an identifier:
// neither carries anything else into X-Forwarded-For or an audit record.
func TestZonesAndRelayIDs(t *testing.T) {
	for _, bad := range []string{"fe80::1%eth0", "fe80::1%25eth0", "::1%x, 203.0.113.9", "fe80::1%"} {
		if _, ok := ParseOrigin(Origin{Address: bad}.Marshal()); ok {
			t.Errorf("origin %q accepted", bad)
		}
		if _, _, ok := ParseHello(Hello + "relay-1 " + bad); ok {
			t.Errorf("hello with %q accepted", bad)
		}
	}
	for id, want := range map[string]bool{
		"relay-1": true, "0b0e0c7e-5d0a-4d5e-9d53-1f0a3c1b2a11": true, "A9": true,
		"relay_1": false, "relay,1": false, "relay\t1": false, "rélay": false, "a/b": false, "a\r": false,
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": false,
	} {
		if _, _, ok := ParseHello(Hello + id + " 203.0.113.9"); ok != want {
			t.Errorf("relay ID %q: accepted %v", id, ok)
		}
	}
	if _, addr, ok := ParseHello(Hello + "relay-1 2001:db8::1"); !ok || addr != "2001:db8::1" {
		t.Errorf("IPv6 without a zone: %q %v", addr, ok)
	}
}
