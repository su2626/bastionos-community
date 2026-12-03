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
