// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package license

import (
	"strings"
	"testing"
)

func TestSplitBundle(t *testing.T) {
	for _, c := range []struct {
		in       string
		ok       bool
		lic, reg string
	}{
		{`{"license":"L","registry":"R"}`, true, "L", "R"},
		{`{"license":"L"}`, true, "L", ""},
		{`{"format":"bastionos-license","v":1,"payload":"x","sig":"y"}`, false, "", ""},
		{`{"license":"L","registry":"R","other":1}`, false, "", ""},
		{`{"license":"L","registry":""}`, false, "", ""},
		{`{"license":""}`, false, "", ""},
		{`{"license":"L"} {}`, false, "", ""},
		{`{"license":1}`, false, "", ""},
		{`not json`, false, "", ""},
		{`{"license":"` + strings.Repeat("a", MaxBundleSize) + `"}`, false, "", ""},
	} {
		lic, reg, ok := SplitBundle([]byte(c.in))
		if ok != c.ok || string(lic) != c.lic || string(reg) != c.reg {
			t.Errorf("%.60s: %q %q %v", c.in, lic, reg, ok)
		}
	}
}
