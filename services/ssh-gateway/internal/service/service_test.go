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

func TestSSHListenerNeedsControlPlaneAndOpenBao(t *testing.T) {
	cfg := config.NewWith(func(k string) (string, bool) {
		v, ok := map[string]string{"BASTION_SSH_HOST_KEY_FILE": "/nonexistent"}[k]
		return v, ok
	})
	a := app.New(Name, cfg, config.LoadBase(cfg), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := Setup(a); err != nil {
		t.Fatal(err)
	}
	err := a.Config.Err()
	if err == nil || !strings.Contains(err.Error(), "internal mTLS") || !strings.Contains(err.Error(), "OpenBao") {
		t.Fatalf("started without its dependencies: %v", err)
	}
}

func TestWebTerminalConfiguration(t *testing.T) {
	if err := build(t, map[string]string{"BASTION_SSH_WEB_ADDR": ":8090"}).Config.Err(); err == nil ||
		!strings.Contains(err.Error(), "BASTION_SSH_HOST_KEY_FILE") {
		t.Fatalf("web terminals without the SSH listener: %v", err)
	}
	err := build(t, map[string]string{"BASTION_SSH_HOST_KEY_FILE": "/nonexistent", "BASTION_SSH_WEB_ORIGINS": "console.example, [bad"}).Config.Err()
	if err == nil || !strings.Contains(err.Error(), "BASTION_SSH_WEB_ORIGINS") {
		t.Fatalf("invalid origin pattern accepted: %v", err)
	}
}

func TestControlPlaneLossLimitConfiguration(t *testing.T) {
	for _, v := range []string{"10s", "-1m", "soon"} {
		err := build(t, map[string]string{"BASTION_SSH_HOST_KEY_FILE": "/nonexistent", "BASTION_SSH_CONTROLPLANE_LOSS_LIMIT": v}).Config.Err()
		if err == nil || !strings.Contains(err.Error(), "BASTION_SSH_CONTROLPLANE_LOSS_LIMIT") {
			t.Errorf("%q accepted: %v", v, err)
		}
	}
	for _, v := range []string{"0", "30s", "1h"} {
		err := build(t, map[string]string{"BASTION_SSH_HOST_KEY_FILE": "/nonexistent", "BASTION_SSH_CONTROLPLANE_LOSS_LIMIT": v}).Config.Err()
		if err != nil && strings.Contains(err.Error(), "BASTION_SSH_CONTROLPLANE_LOSS_LIMIT") {
			t.Errorf("%q refused: %v", v, err)
		}
	}
}
