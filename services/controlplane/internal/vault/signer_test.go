// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package vault

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseSignature(t *testing.T) {
	sig := make([]byte, 64)
	sig[0] = 7
	got, v, err := parseSignature("vault:v3:" + base64.StdEncoding.EncodeToString(sig))
	if err != nil || v != 3 || got[0] != 7 {
		t.Fatalf("%v %d %v", got, v, err)
	}
	for _, bad := range []string{"", "vault:v1", "vault:x1:AA==", "vault:v0:" + base64.StdEncoding.EncodeToString(sig), "vault:v1:AA==", "other:v1:" + base64.StdEncoding.EncodeToString(sig)} {
		if _, _, err := parseSignature(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestParsePublicKeys(t *testing.T) {
	k := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	got, err := parsePublicKeys(map[string]any{"1": map[string]any{"public_key": k}, "2": map[string]any{"public_key": k}})
	if err != nil || len(got) != 2 || len(got[2]) != 32 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []any{nil, map[string]any{"x": map[string]any{"public_key": k}}, map[string]any{"1": map[string]any{"public_key": "AA=="}}} {
		if _, err := parsePublicKeys(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
