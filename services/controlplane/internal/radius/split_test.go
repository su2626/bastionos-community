// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package radius

import "testing"

func TestSplitServer(t *testing.T) {
	for in, want := range map[string]string{
		"radius.corp":        "radius.corp:1812",
		"radius.corp:1645":   "radius.corp:1645",
		"10.0.0.5":           "10.0.0.5:1812",
		"[2001:db8::1]:1812": "[2001:db8::1]:1812",
		"2001:db8::1":        "[2001:db8::1]:1812",
	} {
		if got, err := SplitServer(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "a:0", "a:70000", "a:x", "a b", "user@host", ":1812"} {
		if _, err := SplitServer(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
