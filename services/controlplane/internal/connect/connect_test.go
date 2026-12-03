// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import "testing"

func TestParseLogin(t *testing.T) {
	for in, want := range map[string]*struct {
		user string
		t    Target
	}{
		"alice#root@web-01":       {"alice", Target{Account: "root", Asset: "web-01"}},
		"alice#root@web-01#acme":  {"alice", Target{Account: "root", Asset: "web-01", Org: "acme"}},
		"alice#admin@corp@web-01": {"alice", Target{Account: "admin@corp", Asset: "web-01"}},
		"a.b@x.io#root@db 1#acme": {"a.b@x.io", Target{Account: "root", Asset: "db 1", Org: "acme"}},
		"alice#root@a#b#acme":     {"alice", Target{Account: "root", Asset: "a#b", Org: "acme"}},
		"alice":                   nil,
		"#root@web-01":            nil,
		"alice#root":              nil,
		"alice#@web-01":           nil,
		"alice#root@":             nil,
		"alice#root@web-01#":      nil,
	} {
		user, got, ok := ParseLogin(in)
		if want == nil {
			if ok {
				t.Errorf("%q accepted: %q %+v", in, user, got)
			}
			continue
		}
		if !ok || user != want.user || got != want.t {
			t.Errorf("%q: %q %+v %v, want %q %+v", in, user, got, ok, want.user, want.t)
		}
	}
}
