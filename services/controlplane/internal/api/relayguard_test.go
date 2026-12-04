// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/relaylink"
)

// muxPatterns lists the patterns registered on mux. http.ServeMux does not
// export them: they are read from its routing index, and the callers check
// that the ones they registered are found, so that a change of the
// standard library fails the test instead of emptying it.
func muxPatterns(t *testing.T, mux *http.ServeMux) []string {
	t.Helper()
	index := reflect.ValueOf(mux).Elem().FieldByName("index")
	if !index.IsValid() {
		t.Fatal("http.ServeMux has no routing index any more: list its patterns another way")
	}
	var out []string
	add := func(list reflect.Value) {
		for i := range list.Len() {
			out = append(out, list.Index(i).Elem().FieldByName("str").String())
		}
	}
	segments, multis := index.FieldByName("segments"), index.FieldByName("multis")
	if !segments.IsValid() || !multis.IsValid() {
		t.Fatal("http.ServeMux's routing index changed: list its patterns another way")
	}
	for it := segments.MapRange(); it.Next(); {
		add(it.Value())
	}
	add(multis)
	slices.Sort(out)
	return slices.Compact(out)
}

var wildcard = regexp.MustCompile(`\{[^}]*\}`)

// requestFor builds a request that mux routes to pattern.
func requestFor(pattern string) *http.Request {
	method, path := http.MethodGet, pattern
	if m, p, ok := strings.Cut(pattern, " "); ok {
		method, path = m, strings.TrimSpace(p)
	}
	if i := strings.Index(path, "/"); i > 0 {
		path = path[i:] // a host
	}
	path, exact := strings.CutSuffix(path, "{$}")
	path = wildcard.ReplaceAllString(path, uuid.NewString())
	if !exact && strings.HasSuffix(path, "/") {
		path += "x"
	}
	return httptest.NewRequest(method, path, nil)
}

// TestRelayGuardCoversTheWholeMux: through a relay, the public mux answers
// with the API's closed list or refuses, pattern by pattern, whoever
// registered the handler. An extension's SCIM endpoint sits under the
// API's path on a more specific pattern, which the API's validator never
// sees: it used to be served to the Internet (penetration test of
// 2026-12-04, F1).
func TestRelayGuardCoversTheWholeMux(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	mux := http.NewServeMux()
	served := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }
	// What the platform and an Enterprise build register beside the API.
	extra := []string{
		"GET /healthz", "GET /readyz", "GET /version",
		BasePath + "/scim/v2/",
		"GET " + BasePath + "/enterprise/ping",
		"POST " + BasePath + "/orgs/{orgId}/modules/{id}/run",
		"GET /branding/logo",
		"/{$}",
		"/internal/",
	}
	for _, p := range extra {
		mux.HandleFunc(p, served)
	}
	if err := Mount(mux, &Server{}, log); err != nil {
		t.Fatal(err)
	}
	guarded := GuardRelay(mux)

	patterns := muxPatterns(t, mux)
	for _, p := range append([]string{apiPattern}, extra...) {
		if !slices.Contains(patterns, p) {
			t.Fatalf("pattern %q not found among the mux's %v", p, patterns)
		}
	}
	if len(patterns) != len(extra)+1 {
		t.Fatalf("patterns: %v", patterns)
	}
	for _, p := range patterns {
		// From inside, the guard changes nothing.
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, requestFor(p))
		if p != apiPattern && rec.Code != http.StatusNoContent {
			t.Errorf("%s from inside: %d", p, rec.Code)
		}
		// Through a relay: the API's validator decides, or it is refused.
		for _, marker := range []string{uuid.NewString(), "", "not a relay"} {
			req := requestFor(p)
			req.Header.Set(relaylink.EntryHeader, marker)
			rec = httptest.NewRecorder()
			guarded.ServeHTTP(rec, req)
			if p == apiPattern {
				// No operation there, so the validator answers before its
				// own relay check; the closed list is tested with the API.
				if rec.Code != http.StatusNotFound {
					t.Errorf("%s through a relay: %d, want the API's own answer", p, rec.Code)
				}
				continue
			}
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "RELAY_REFUSED") {
				t.Errorf("%s through a relay (marker %q): %d %s", p, marker, rec.Code, rec.Body.String())
			}
		}
	}

	// The paths of the finding, and a path the mux would only redirect.
	for path, want := range map[string]int{
		BasePath + "/scim/v2/" + uuid.NewString() + "/Users": http.StatusForbidden,
		BasePath + "/scim/v2":                                http.StatusForbidden,
		BasePath + "/users":                                  http.StatusForbidden, // the closed list
		"/healthz":                                           http.StatusForbidden,
		"/nothing/here":                                      http.StatusForbidden,
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set(relaylink.EntryHeader, uuid.NewString())
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		if rec.Code != want || !strings.Contains(rec.Body.String(), "RELAY_REFUSED") {
			t.Errorf("GET %s through a relay: %d %s", path, rec.Code, rec.Body.String())
		}
	}
}
