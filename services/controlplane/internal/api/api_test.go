// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/auth"
)

func newMux(t *testing.T, ready bool) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	s := &Server{Service: "controlplane", Version: "1.2.3", Health: func(context.Context) (string, map[string]string, bool) {
		if ready {
			return "ready", map[string]string{"database": "ok"}, true
		}
		return "not_ready", map[string]string{"database": "failed"}, false
	}, Auth: &fakeAuth{}, Directory: fakeDirectory{}}
	if err := Mount(mux, s, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	return mux
}

func do(mux http.Handler, method, path, body string) *httptest.ResponseRecorder {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	signIn(req)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

type problem struct {
	Type, Title, Code, Detail string
	Status                    int
	Errors                    []struct{ Field, Message string }
}

func decodeProblem(t *testing.T, rec *httptest.ResponseRecorder) problem {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("content type %q, body %s", ct, rec.Body)
	}
	var p problem
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Status != rec.Code || p.Code == "" || !strings.HasPrefix(p.Type, "https://bastion-os.com/problems/") {
		t.Fatalf("malformed problem %+v (HTTP %d)", p, rec.Code)
	}
	return p
}

func TestSystemHealth(t *testing.T) {
	for _, ready := range []bool{true, false} {
		// Without a session: the status alone (PT-04).
		rec := serve(newMux(t, ready), request(http.MethodGet, "/api/v1/system/health", "", "", ""))
		var anon map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &anon); err != nil || anon["version"] != "" || len(anon["checks"].(map[string]any)) != 0 || anon["status"] == "" {
			t.Fatalf("anonymous body %s", rec.Body)
		}
		for _, cookie := range []string{"partial", "enrol"} {
			r := serve(newMux(t, ready), request(http.MethodGet, "/api/v1/system/health", "", cookie, ""))
			if strings.Contains(r.Body.String(), "1.2.3") {
				t.Fatalf("%s session sees the version: %s", cookie, r.Body)
			}
		}
		rec = serve(newMux(t, ready), request(http.MethodGet, "/api/v1/system/health", "", validCookie, ""))
		want := http.StatusOK
		if !ready {
			want = http.StatusServiceUnavailable
		}
		if rec.Code != want || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("ready=%v: %d %v", ready, rec.Code, rec.Header())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["service"] != "controlplane" || body["version"] != "1.2.3" {
			t.Fatalf("body %s", rec.Body)
		}
	}
}

func TestRequestsAreValidatedAgainstTheContract(t *testing.T) {
	mux := newMux(t, true)
	for name, c := range map[string]struct{ method, path, body, field string }{
		"path uuid":         {http.MethodGet, "/api/v1/orgs/not-a-uuid", "", "path.orgId"},
		"limit too large":   {http.MethodGet, "/api/v1/orgs?limit=10000", "", "query.limit"},
		"unknown enum":      {http.MethodGet, "/api/v1/orgs?status=deleted", "", "query.status"},
		"cursor charset":    {http.MethodGet, "/api/v1/orgs?cursor=%27%20OR%201%3D1", "", "query.cursor"},
		"bad slug":          {http.MethodPost, "/api/v1/orgs", `{"slug":"Bad Slug","display_name":"x"}`, "body"},
		"unknown field":     {http.MethodPost, "/api/v1/orgs", `{"slug":"acme","display_name":"x","is_system":true}`, "body"},
		"missing field":     {http.MethodPost, "/api/v1/orgs", `{"slug":"acme"}`, "body"},
		"empty update":      {http.MethodPatch, "/api/v1/orgs/0193a9b0-6c1e-7cc4-9a51-2f3c8d7e1a42", `{}`, "body"},
		"not json":          {http.MethodPost, "/api/v1/orgs", `slug=acme`, "body"},
		"short idempotency": {http.MethodPost, "/api/v1/orgs", "", "header.Idempotency-Key"},
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
			if c.body != "" || c.method == http.MethodPost {
				req.Header.Set("Content-Type", "application/json")
			}
			if name == "short idempotency" {
				req = httptest.NewRequest(c.method, c.path, strings.NewReader(`{"slug":"acme","display_name":"x"}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Idempotency-Key", "x")
			}
			signIn(req)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			p := decodeProblem(t, rec)
			if p.Code != "VALIDATION_FAILED" || len(p.Errors) == 0 || !strings.HasPrefix(p.Errors[0].Field, c.field) {
				t.Fatalf("problem %+v", p)
			}
			if strings.Contains(rec.Body.String(), "OR 1=1") || strings.Contains(rec.Body.String(), "Bad Slug") {
				t.Fatalf("problem echoes the submitted value: %s", rec.Body)
			}
		})
	}
}

func TestUnknownRoutes(t *testing.T) {
	mux := newMux(t, true)
	if rec := do(mux, http.MethodGet, "/api/v1/nope", ""); rec.Code != http.StatusNotFound || decodeProblem(t, rec).Code != "NOT_FOUND" {
		t.Fatalf("unknown path: %d", rec.Code)
	}
	if rec := do(mux, http.MethodDelete, "/api/v1/orgs/0193a9b0-6c1e-7cc4-9a51-2f3c8d7e1a42", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("organizations are never deleted: %d", rec.Code)
	}
}

func TestOversizedBodiesAreRejectedBeforeDecoding(t *testing.T) {
	mux := newMux(t, true)
	big := `{"slug":"acme","display_name":"` + strings.Repeat("a", MaxBodyBytes) + `"}`
	rec := do(mux, http.MethodPost, "/api/v1/orgs", big)
	if rec.Code != http.StatusRequestEntityTooLarge || decodeProblem(t, rec).Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("declared length: %d %s", rec.Code, rec.Body)
	}
	// Chunked: no Content-Length, so only the reader limit applies.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/orgs", io.MultiReader(strings.NewReader(big)))
	signIn(req)
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || decodeProblem(t, rec).Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("streamed body: %d %s", rec.Code, rec.Body)
	}
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// Every answer of the API is no-store unless its operation says otherwise
// (W5-WEB-01): /auth/sso/providers declares no Cache-Control.
func TestAPIAnswersAreNotCached(t *testing.T) {
	rec := serve(newMux(t, true), request(http.MethodGet, "/api/v1/auth/sso/providers", "", validCookie, ""))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	rec = serve(newMux(t, true), request(http.MethodGet, "/api/v1/branding", "", validCookie, ""))
	if rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("branding: %q", rec.Header().Get("Cache-Control"))
	}
}

// A refused request (403) is logged once with its user, organization,
// method and route pattern, and nothing of the raw URL (ASVS 16.3.2).
func TestRefusalsAreLogged(t *testing.T) {
	var buf bytes.Buffer
	mux := http.NewServeMux()
	s := &Server{Service: "controlplane", Version: "1.2.3", Auth: &fakeAuth{}, Directory: fakeDirectory{}}
	if err := Mount(mux, s, slog.New(slog.NewJSONHandler(&buf, nil))); err != nil {
		t.Fatal(err)
	}
	// Allowed: nothing is logged.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	signIn(req)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || buf.Len() != 0 {
		t.Fatalf("allowed request: HTTP %d, log %q", rec.Code, buf.String())
	}
	// Refused: one line.
	req = httptest.NewRequest(http.MethodPatch, "/api/v1/orgs/"+testOrg.ID.String()+"?token=s3cr3t", strings.NewReader(`{"status":"disabled"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: validCookie})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("HTTP %d, body %s", rec.Code, rec.Body)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("log lines: %q", buf.String())
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"level": "WARN", "msg": "authorization denied", "method": http.MethodPatch,
		"route": "/orgs/{orgId}", "operation": "UpdateOrganization",
		"user_id": testUser.ID.String(), "username": testUser.Username, "org_id": testOrg.ID.String(),
	}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("%s = %v, want %v (line %s)", k, line[k], v, lines[0])
		}
	}
	for _, secret := range []string{"s3cr3t", validCookie, validCSRF, "disabled"} {
		if strings.Contains(lines[0], secret) {
			t.Errorf("log line holds %q: %s", secret, lines[0])
		}
	}
}
