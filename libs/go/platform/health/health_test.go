// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package health

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func get(t *testing.T, h http.Handler) (*httptest.ResponseRecorder, Report) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	var rep Report
	_ = json.Unmarshal(rec.Body.Bytes(), &rep)
	return rec, rep
}

func TestLiveness(t *testing.T) {
	rec := httptest.NewRecorder()
	LivenessHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("liveness: %d %s", rec.Code, rec.Body)
	}
}

func TestReadyWithoutChecks(t *testing.T) {
	r := NewRegistry(time.Second, quietLogger())
	rec, rep := get(t, r.ReadinessHandler())
	if rec.Code != http.StatusOK || rep.Status != "ready" {
		t.Fatalf("got %d %+v", rec.Code, rep)
	}
}

func TestFailingCheckDoesNotLeakDetails(t *testing.T) {
	r := NewRegistry(time.Second, quietLogger())
	r.Register("db", func(context.Context) error {
		return errors.New("dial tcp 10.0.0.5:5432: password=hunter2 rejected")
	})
	r.Register("cache", func(context.Context) error { return nil })
	rec, rep := get(t, r.ReadinessHandler())
	if rec.Code != http.StatusServiceUnavailable || rep.Status != "not_ready" {
		t.Fatalf("got %d %+v", rec.Code, rep)
	}
	if rep.Checks["db"] != StatusFailed || rep.Checks["cache"] != StatusOK {
		t.Fatalf("checks: %+v", rep.Checks)
	}
	for _, leak := range []string{"hunter2", "10.0.0.5", "dial"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("response leaks %q: %s", leak, rec.Body)
		}
	}
}

// A degraded check that fails is reported, and the instance stays ready
// (ADR-0048); a required check that fails still makes it unready.
func TestDegradedCheckLeavesInstanceReady(t *testing.T) {
	r := NewRegistry(time.Second, quietLogger())
	r.Register("database", func(context.Context) error { return nil })
	r.RegisterDegraded("openbao", func(context.Context) error { return errors.New("unreachable") })
	rec, rep := get(t, r.ReadinessHandler())
	if rec.Code != http.StatusOK || rep.Status != "degraded" {
		t.Fatalf("got %d %+v", rec.Code, rep)
	}
	if rep.Checks["openbao"] != StatusFailed || rep.Checks["database"] != StatusOK {
		t.Fatalf("checks: %+v", rep.Checks)
	}

	r.Register("database", func(context.Context) error { return errors.New("down") })
	rec, rep = get(t, r.ReadinessHandler())
	if rec.Code != http.StatusServiceUnavailable || rep.Status != "not_ready" {
		t.Fatalf("required check failing: got %d %+v", rec.Code, rep)
	}

	// Replacing a degraded check by a required one of the same name, and
	// back, takes the last registration.
	r.Register("database", func(context.Context) error { return nil })
	r.RegisterDegraded("database", func(context.Context) error { return errors.New("down") })
	if rec, _ := get(t, r.ReadinessHandler()); rec.Code != http.StatusOK {
		t.Fatalf("re-registered as degraded: got %d", rec.Code)
	}

	r.SetDraining()
	if rec, rep := get(t, r.ReadinessHandler()); rec.Code != http.StatusServiceUnavailable || rep.Status != "draining" {
		t.Fatalf("draining: got %d %+v", rec.Code, rep)
	}
}

func TestDrainingFailsReadiness(t *testing.T) {
	r := NewRegistry(time.Second, quietLogger())
	r.SetDraining()
	rec, rep := get(t, r.ReadinessHandler())
	if rec.Code != http.StatusServiceUnavailable || rep.Status != "draining" {
		t.Fatalf("got %d %+v", rec.Code, rep)
	}
}

func TestCheckTimeoutAndPanic(t *testing.T) {
	r := NewRegistry(50*time.Millisecond, quietLogger())
	r.Register("slow", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	r.Register("panics", func(context.Context) error { panic("boom") })
	start := time.Now()
	rep, ready := r.Evaluate(context.Background())
	if ready || rep.Checks["slow"] != StatusFailed || rep.Checks["panics"] != StatusFailed {
		t.Fatalf("unexpected: ready=%v %+v", ready, rep)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout not enforced")
	}
}

func TestTCPCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	if err := TCPCheck(addr)(context.Background()); err != nil {
		t.Fatalf("open port: %v", err)
	}
	_ = ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := TCPCheck(addr)(ctx); err == nil {
		t.Fatal("closed port reported reachable")
	}
}

func TestOpenBaoHealthCheck(t *testing.T) {
	for _, tc := range []struct {
		code int
		ok   bool
	}{{200, true}, {429, false}, {501, false}, {503, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/sys/health" || r.URL.Query().Get("standbyok") != "true" {
				t.Errorf("unexpected request %s", r.URL)
			}
			if r.Header.Get("X-Vault-Token") != "" {
				t.Error("health check must not send a token")
			}
			w.WriteHeader(tc.code)
		}))
		err := OpenBaoHealthCheck(srv.Client(), srv.URL)(context.Background())
		srv.Close()
		if (err == nil) != tc.ok {
			t.Errorf("status %d: err=%v, want ok=%v", tc.code, err, tc.ok)
		}
	}
}
