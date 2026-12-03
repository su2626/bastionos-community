// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package panicmode

import (
	"strings"
	"testing"
)

func TestValidReason(t *testing.T) {
	for r, want := range map[string]bool{
		"intrusion":               true,
		"  padded  ":              true,
		"":                        false,
		"   ":                     false,
		"line\nbreak":             false,
		strings.Repeat("é", 500):  true,
		strings.Repeat("x", 501):  false,
		string([]byte{0xff, 'a'}): false,
	} {
		if got := ValidReason(r); got != want {
			t.Errorf("ValidReason(%q) = %v", r, got)
		}
	}
}

func TestParseKey(t *testing.T) {
	raw := make([]byte, keyBytes)
	raw[0], raw[31] = 7, 9
	key := KeyPrefix + keyEncoding.EncodeToString(raw)
	for _, in := range []string{key, strings.ToLower(key), "  " + key + "\n",
		KeyPrefix + strings.Join(strings.SplitAfterN(key[len(KeyPrefix):], "", 4), "-")} {
		got, ok := parseKey(in)
		if !ok || string(got) != string(raw) {
			t.Errorf("parseKey(%q) = %v, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", key[len(KeyPrefix):], KeyPrefix, KeyPrefix + "AAAA", key + "AA", "BPK2-" + key[len(KeyPrefix):]} {
		if _, ok := parseKey(in); ok {
			t.Errorf("parseKey(%q) accepted", in)
		}
	}
}
