// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/config"
	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
)

func build(t *testing.T, env map[string]string) *app.App {
	t.Helper()
	cfg := config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	a := app.New(Name, cfg, config.LoadBase(cfg), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := Setup(a); err != nil {
		t.Fatal(err)
	}
	return a
}

func systemHealthOf(t *testing.T, a *app.App) (int, apigen.SystemHealth) {
	t.Helper()
	rec := httptest.NewRecorder()
	a.Mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/system/health", nil))
	var body apigen.SystemHealth
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body: %s", rec.Body)
	}
	if len(body.Checks) != 0 || body.Version != "" {
		t.Fatalf("checks or version without a session (PT-04): %s", rec.Body)
	}
	// The checks are shown to a signed-in session only (api tests): read
	// them from the registry the endpoint reports.
	rep, _ := a.Health.Evaluate(context.Background())
	body.Checks = map[string]apigen.SystemHealthChecks{}
	for k, v := range rep.Checks {
		body.Checks[k] = apigen.SystemHealthChecks(v)
	}
	return rec.Code, body
}

func TestSystemHealthWithoutDependencies(t *testing.T) {
	code, body := systemHealthOf(t, build(t, nil))
	if code != http.StatusOK || body.Service != Name || body.Status != "ready" {
		t.Fatalf("got %d %+v", code, body)
	}
}

func TestSystemHealthReportsUnreachableDependency(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens any more
	// A shared service out of reach is reported, and the control plane
	// stays in the load balancer (ADR-0048).
	code, body := systemHealthOf(t, build(t, map[string]string{"BASTION_DEPENDENCIES": "nats=" + addr}))
	if code != http.StatusOK || body.Status != "degraded" || body.Checks["nats"] != "failed" {
		t.Fatalf("got %d %+v", code, body)
	}
}

func TestOpenBaoCheckRegistered(t *testing.T) {
	bao := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable) // sealed
	}))
	defer bao.Close()
	code, body := systemHealthOf(t, build(t, map[string]string{"BASTION_OPENBAO_ADDR": bao.URL, "BASTION_OPENBAO_ALLOW_HTTP": "true"}))
	if code != http.StatusOK || body.Status != "degraded" || body.Checks["openbao"] != "failed" {
		t.Fatalf("sealed OpenBao must be reported, as a degraded check: %d %+v", code, body)
	}
}

func TestInvalidOpenBaoAddr(t *testing.T) {
	for _, addr := range []string{"bao:8200", "http://bao:8200"} {
		a := build(t, map[string]string{"BASTION_OPENBAO_ADDR": addr})
		if a.Config.Err() == nil {
			t.Fatalf("%s: expected configuration error", addr)
		}
	}
}

// A customer-managed OpenBao served over TLS by a private CA.
func TestExternalOpenBaoWithPrivateCA(t *testing.T) {
	bao := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/sys/health" || r.Header.Get("X-Vault-Token") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer bao.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bao.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	code, body := systemHealthOf(t, build(t, map[string]string{"BASTION_OPENBAO_ADDR": bao.URL, "BASTION_OPENBAO_CA_FILE": ca}))
	if code != http.StatusOK || body.Checks["openbao"] != "ok" {
		t.Fatalf("external OpenBao with private CA: %d %+v", code, body)
	}
	code, body = systemHealthOf(t, build(t, map[string]string{"BASTION_OPENBAO_ADDR": bao.URL}))
	if code != http.StatusOK || body.Status != "degraded" || body.Checks["openbao"] != "failed" {
		t.Fatalf("untrusted certificate must fail the openbao check: %d %+v", code, body)
	}
}

func TestPublicHost(t *testing.T) {
	for h, ok := range map[string]bool{
		"": true, "bastion.example.com": true, "10.0.0.5": true, "[2001:db8::1]": true,
		"a b": false, "$(id)": false, "x;y": false, "'x'": false, "user@host": false,
	} {
		if publicHost(h) != ok {
			t.Errorf("publicHost(%q) = %v", h, !ok)
		}
	}
}
