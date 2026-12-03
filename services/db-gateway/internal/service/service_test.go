// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/config"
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

func readyCode(a *app.App) int {
	rec := httptest.NewRecorder()
	a.Mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	return rec.Code
}

func TestReadyWhenControlPlaneAlive(t *testing.T) {
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cp.Close()
	if code := readyCode(build(t, map[string]string{"BASTION_CONTROLPLANE_URL": cp.URL})); code != http.StatusOK {
		t.Fatalf("readyz = %d", code)
	}
}

func TestFailClosedWhenControlPlaneDown(t *testing.T) {
	cp := httptest.NewServer(http.NotFoundHandler())
	url := cp.URL
	cp.Close()
	if code := readyCode(build(t, map[string]string{"BASTION_CONTROLPLANE_URL": url})); code != http.StatusServiceUnavailable {
		t.Fatalf("readyz = %d, want 503", code)
	}
}

func TestInvalidControlPlaneURL(t *testing.T) {
	if build(t, map[string]string{"BASTION_CONTROLPLANE_URL": "controlplane:8080"}).Config.Err() == nil {
		t.Fatal("expected configuration error")
	}
}

func TestPostgresListenerNeedsTLSAndControlPlane(t *testing.T) {
	err := build(t, map[string]string{"BASTION_DB_POSTGRES_ADDR": "127.0.0.1:0", "BASTION_DB_SERVER_TLS": "allow"}).Config.Err()
	if err == nil {
		t.Fatal("expected configuration errors")
	}
	for _, want := range []string{"BASTION_DB_TLS_CERT_FILE", "internal mTLS", "OpenBao", "BASTION_DB_SERVER_TLS"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestMySQLListenerNeedsTLSAndControlPlane(t *testing.T) {
	err := build(t, map[string]string{"BASTION_DB_MYSQL_ADDR": "127.0.0.1:0"}).Config.Err()
	if err == nil {
		t.Fatal("expected configuration errors")
	}
	for _, want := range []string{"BASTION_DB_MYSQL_ADDR", "BASTION_DB_TLS_CERT_FILE", "internal mTLS", "OpenBao"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestKubernetesListenerNeedsTLSAndControlPlane(t *testing.T) {
	err := build(t, map[string]string{"BASTION_DB_KUBERNETES_ADDR": "127.0.0.1:0"}).Config.Err()
	if err == nil {
		t.Fatal("expected configuration errors")
	}
	for _, want := range []string{"BASTION_DB_KUBERNETES_ADDR", "BASTION_DB_TLS_CERT_FILE", "internal mTLS", "OpenBao"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestWorkbenchNeedsAnSQLListener(t *testing.T) {
	err := build(t, map[string]string{"BASTION_DB_WEB_ADDR": "127.0.0.1:0", "BASTION_DB_WEB_ORIGINS": "[bad"}).Config.Err()
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"BASTION_DB_WEB_ADDR", "BASTION_DB_WEB_ORIGINS"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%q not in %v", want, err)
		}
	}
	// Redis and MongoDB are not opened in the workbench.
	err = build(t, map[string]string{"BASTION_DB_WEB_ADDR": "127.0.0.1:0", "BASTION_DB_REDIS_ADDR": "127.0.0.1:0"}).Config.Err()
	if err == nil || !strings.Contains(err.Error(), "the SQL workbench needs") {
		t.Fatalf("redis only: %v", err)
	}
}
