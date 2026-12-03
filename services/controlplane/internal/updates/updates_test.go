// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package updates

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.1.0", "1.2.0", true},
		{"1.1.0", "1.1.1", true},
		{"1.9.0", "1.10.0", true},
		{"1.1.0", "2.0.0", true},
		{"v1.1.0", "1.1.1", true},
		{"1.1.0", "1.1.0", false},
		{"1.2.0", "1.1.9", false},
		{"0.0.0-dev", "1.1.0", false},
		{"main", "1.1.0", false},
		{"1.1.0", "1.2.0-rc.1", false},
		{"1.1.0", "01.2.0", false},
		{"1.1.0", "", false},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// script is an installer naming v as the latest release.
func script(v string) string {
	return "#!/usr/bin/env bash\n# BASTION_LATEST=0.0.1 in a comment\nset -euo pipefail\nBASTION_LATEST=" + v + "\n\nmain() { :; }\n"
}

func TestLatestOfTheInstaller(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "deploy", "install", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := Latest(b)
	if err != nil || !release(v) {
		t.Fatalf("deploy/install/install.sh: %q %v", v, err)
	}
	if v, err := Latest([]byte("BASTION_LATEST=1.3.0\r\n")); err != nil || v != "1.3.0" {
		t.Fatalf("CRLF: %q %v", v, err)
	}
}

func TestCheckURL(t *testing.T) {
	for _, ok := range []string{DefaultURL, "https://mirror.example.com/bastionos/install.sh"} {
		if err := CheckURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "http://example.com/latest.json", "file:///etc/passwd", "https://u:p@example.com/x", "example.com/latest.json"} {
		if CheckURL(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// serve answers body and records what the control plane sent.
func serve(t *testing.T, status int, body string) (*httptest.Server, *http.Request) {
	t.Helper()
	got := new(http.Request)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = *r.Clone(context.Background())
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

func checker(srv *httptest.Server, current string) *Checker {
	c := New(current, srv.URL+"/install.sh", true)
	c.Client = srv.Client()
	return c
}

func TestCheck(t *testing.T) {
	srv, req := serve(t, 200, script("1.2.0"))
	c := checker(srv, "1.1.0")
	if st := c.Report().Status; st != Pending {
		t.Fatalf("before a check: %s", st)
	}
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := c.Report()
	if r.Status != Available || r.Latest != "1.2.0" || r.Current != "1.1.0" || r.CheckedAt.IsZero() {
		t.Fatalf("report: %+v", r)
	}
	// Nothing about the installation in the request.
	if req.URL.RawQuery != "" || req.Header.Get("User-Agent") != "BastionOS" || req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
		t.Fatalf("request: %s %v", req.URL, req.Header)
	}
}

func TestCurrent(t *testing.T) {
	for _, latest := range []string{"1.1.0", "1.0.0"} {
		srv, _ := serve(t, 200, script(latest))
		c := checker(srv, "1.1.0")
		if err := c.Check(context.Background()); err != nil || c.Report().Status != Current {
			t.Fatalf("latest %s: %v %+v", latest, err, c.Report())
		}
	}
}

func TestRefusedAnswers(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
	}{
		"not found":    {404, script("9.9.9")},
		"html":         {200, `<html>BASTION_LATEST=1.2.0</html>`},
		"pre-release":  {200, script("1.2.0-rc.1")},
		"injection":    {200, script("1.2.0;rm -rf /")},
		"no version":   {200, "#!/usr/bin/env bash\nset -e\n"},
		"too large":    {200, script("1.2.0") + strings.Repeat("#", maxDocument)},
		"main":         {200, script("main")},
		"leading zero": {200, script("1.02.0")},
		"indented":     {200, "  BASTION_LATEST=1.2.0\n"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _ := serve(t, tc.status, tc.body)
			c := checker(srv, "1.1.0")
			if err := c.Check(context.Background()); err == nil {
				t.Fatal("accepted")
			}
			if r := c.Report(); r.Status != Failed || r.Latest != "" {
				t.Fatalf("report: %+v", r)
			}
		})
	}
}

// A failure after a success keeps the release found.
func TestFailureKeepsLatest(t *testing.T) {
	body := script("1.2.0")
	status := 200
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c := checker(srv, "1.1.0")
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	status = 503
	if c.Check(context.Background()) == nil {
		t.Fatal("503 accepted")
	}
	if r := c.Report(); r.Status != Failed || r.Latest != "1.2.0" {
		t.Fatalf("report: %+v", r)
	}
}

// Off, or on a development build, Run returns at once: no request.
func TestNoCall(t *testing.T) {
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer srv.Close()
	for _, c := range []*Checker{New("1.1.0", srv.URL, false), New("0.0.0-dev", srv.URL, true), New("main", srv.URL, true)} {
		c.Client = srv.Client()
		done := make(chan struct{})
		go func() { c.Run(context.Background()); close(done) }()
		<-done
		if st := c.Report().Status; st != Disabled && st != Development {
			t.Fatalf("status %s", st)
		}
	}
	if calls != 0 {
		t.Fatalf("%d calls", calls)
	}
}
