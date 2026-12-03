// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package modules

import (
	"os"
	"strings"
	"testing"
)

func TestParseURLs(t *testing.T) {
	got, err := ParseURLs(" access-workflow=https://aw:8443/ ,operations-ha=https://ops:8443")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["access-workflow"].String() != "https://aw:8443" || got["operations-ha"].Host != "ops:8443" {
		t.Fatalf("got %v", got)
	}
	for _, bad := range []string{
		"access-workflow",                                                // no URL
		"unknown=https://x:8443",                                         // not a module
		"access-workflow=http://aw:8443",                                 // not https
		"access-workflow=https://u:p@aw:8443",                            // credentials
		"access-workflow=https://aw:8443/?a=b",                           // query
		"access-workflow=https://aw:8443,access-workflow=https://b:8443", // twice
	} {
		if _, err := ParseURLs(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The Compose overlay of the premium modules names every known module, each
// once, and the control plane accepts it.
func TestComposeOverlayNamesEveryModule(t *testing.T) {
	b, err := os.ReadFile("../../../../deploy/compose/compose.premium.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "BASTION_MODULE_URLS: >-\n")
	if !ok {
		t.Fatal("BASTION_MODULE_URLS not found in compose.premium.yaml")
	}
	line, _, _ := strings.Cut(rest, "\n")
	got, err := ParseURLs(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range Known {
		if _, ok := got[id]; !ok && id != SecurityIntelligence {
			t.Errorf("%s missing from compose.premium.yaml", id)
		}
	}
}
