// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package keymap

import "testing"

func TestLayouts(t *testing.T) {
	fr := ForLocale(0x40c)
	us := ForLocale(0x409)
	if fr.Name != "fr-fr-azerty" || us.Name != "en-us-qwerty" {
		t.Fatalf("layouts %q %q", fr.Name, us.Name)
	}
	if ForLocale(0xdead).Name != "en-us-qwerty" {
		t.Fatal("unknown locale should fall back to en-us")
	}
	cases := []struct {
		l    *Layout
		code uint8
		ext  bool
		st   State
		want uint32
	}{
		{fr, 0x10, false, State{}, 'a'},
		{us, 0x10, false, State{}, 'q'},
		{us, 0x10, false, State{Shift: true}, 'Q'},
		{us, 0x10, false, State{Caps: true}, 'Q'},
		{us, 0x02, false, State{Shift: true}, '!'},
		{fr, 0x03, false, State{AltGr: true}, '~'},
		{us, 0x1c, false, State{}, 0xff0d},          // Return
		{us, 0x47, true, State{}, 0xff50},           // Home
		{us, 0x48, false, State{Num: true}, 0xffb8}, // KP_8
	}
	for _, c := range cases {
		got, ok := c.l.Keysym(c.code, c.ext, c.st)
		if !ok || got != c.want {
			t.Errorf("%s %#x ext=%v %+v = %#x %v, want %#x", c.l.Name, c.code, c.ext, c.st, got, ok, c.want)
		}
	}
	if !fr.HasAltGr() {
		t.Error("fr has AltGr")
	}
	if Of("nope") != nil {
		t.Error("unknown name")
	}
}
