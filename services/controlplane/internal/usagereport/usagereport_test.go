// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package usagereport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func report() *Report {
	return &Report{Format: Format, License: "doc", InstallationID: "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
		MeasuredAt: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC), Version: "1.6.0", PrivilegedUsers: 3, Assets: 42, Organizations: 2}
}

// The report carries the license, the installation ID and three counts,
// nothing else, as JSON to /usage/v1/reports.
func TestOnceSends(t *testing.T) {
	var got map[string]any
	var path, agent string
	cc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, agent = r.URL.Path, r.Header.Get("User-Agent")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		_, _ = w.Write([]byte(`{"received_at":"2026-12-16T10:00:01Z","license_status":"superseded"}`))
	}))
	defer cc.Close()
	r := New(cc.URL+"/", true, func(context.Context) (*Report, error) { return report(), nil })
	r.Client = cc.Client()
	n, err := r.Once(t.Context())
	if err != nil || n != 1 {
		t.Fatalf("once: %d %v", n, err)
	}
	if path != "/usage/v1/reports" || agent != "BastionOS" {
		t.Fatalf("request: %s %s", path, agent)
	}
	keys := []string{}
	for k := range got {
		keys = append(keys, k)
	}
	if len(got) != 8 || got["assets"] != float64(42) || got["license"] != "doc" || got["format"] != float64(1) {
		t.Fatalf("body: %v", keys)
	}
	if st := r.State(); st.Status != Sent || st.LicenseStatus != "superseded" || st.SentAt.IsZero() {
		t.Fatalf("state: %+v", st)
	}
}

// Nothing to report (Community): no request at all.
func TestOnceIdle(t *testing.T) {
	r := New("https://cc.invalid", true, func(context.Context) (*Report, error) { return nil, nil })
	r.Client = &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
		t.Fatal("a request was made")
		return nil, nil
	})}
	if n, err := r.Once(t.Context()); n != 0 || err != nil || r.State().Status != Idle {
		t.Fatalf("idle: %d %v %+v", n, err, r.State())
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A refusal is an error that names the Control Center's reason, kept in
// the state; a failed measure too.
func TestOnceFails(t *testing.T) {
	cc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"LICENSE_REFUSED","detail":"The license is not bound to this installation. (installation)"}`))
	}))
	defer cc.Close()
	r := New(cc.URL, true, func(context.Context) (*Report, error) { return report(), nil })
	r.Client = cc.Client()
	_, err := r.Once(t.Context())
	if err == nil || !strings.Contains(err.Error(), "403 LICENSE_REFUSED: The license is not bound") || r.State().Status != Failed {
		t.Fatalf("refused: %v %+v", err, r.State())
	}
	r = New(cc.URL, true, func(context.Context) (*Report, error) { return nil, errors.New("database down") })
	if _, err := r.Once(t.Context()); err == nil || r.State().Error != "database down" {
		t.Fatalf("measure: %v", err)
	}
}

// Disabled, Run returns at once and nothing is measured.
func TestDisabled(t *testing.T) {
	r := New(DefaultControlCenter, false, func(context.Context) (*Report, error) {
		t.Fatal("measured")
		return nil, nil
	})
	r.Run(t.Context())
	if r.State().Status != Disabled {
		t.Fatalf("state: %+v", r.State())
	}
}

func TestCheckURL(t *testing.T) {
	for _, ok := range []string{"https://control.bastion-os.com", "https://cc.example:8443/"} {
		if CheckURL(ok) != nil {
			t.Errorf("%s refused", ok)
		}
	}
	for _, bad := range []string{"http://control.bastion-os.com", "https://user@cc", "https://cc/?x=1", "cc", ""} {
		if CheckURL(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
