// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package modules

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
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

// DoAs lets a 200 answer of the media type asked through; anything else
// must still be JSON.
func TestDoAs(t *testing.T) {
	status, ctype, answer := http.StatusOK, "application/pdf", "%PDF-1.3"
	var accept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	r := New(map[string]*url.URL{ComplianceCenter: u}, func(string) *http.Client { return srv.Client() })
	c := Caller{Org: uuid.New(), User: uuid.New()}
	res, err := r.DoAs(t.Context(), ComplianceCenter, http.MethodGet, "/x", nil, c, nil, "application/pdf")
	if err != nil || res.Status != http.StatusOK || string(res.Body) != answer || res.ContentType != "application/pdf" ||
		accept != "application/pdf, application/problem+json" {
		t.Fatalf("got %+v %v %q", res, err, accept)
	}
	// Do asks for JSON: the same file is refused.
	if _, err := r.Do(t.Context(), ComplianceCenter, http.MethodGet, "/x", nil, c, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Do took a PDF: %v", err)
	}
	// A problem is still JSON; a file under another status is refused.
	status, ctype, answer = http.StatusNotFound, "application/problem+json", `{"status":404}`
	if res, err := r.DoAs(t.Context(), ComplianceCenter, http.MethodGet, "/x", nil, c, nil, "application/pdf"); err != nil || res.Status != http.StatusNotFound {
		t.Fatalf("got %+v %v", res, err)
	}
	ctype, answer = "application/pdf", "%PDF"
	if _, err := r.DoAs(t.Context(), ComplianceCenter, http.MethodGet, "/x", nil, c, nil, "application/pdf"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a 404 PDF passed: %v", err)
	}
}
