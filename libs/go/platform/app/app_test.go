// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/config"
)

func newTestApp(env map[string]string) *App {
	cfg := config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	return New("test-svc", cfg, config.LoadBase(cfg), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestStandardRoutes(t *testing.T) {
	a := newTestApp(nil)
	for path, want := range map[string]int{"/healthz": 200, "/readyz": 200, "/version": 200, "/nope": 404} {
		rec := httptest.NewRecorder()
		a.Mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", path, rec.Code, want)
		}
	}
	rec := httptest.NewRecorder()
	a.Mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/version", nil))
	var v map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil || v["service"] != "test-svc" {
		t.Fatalf("version body: %s", rec.Body)
	}
}

func TestRegisterTCPDependenciesValidation(t *testing.T) {
	a := newTestApp(map[string]string{"BASTION_DEPENDENCIES": "postgres=postgres:5432, bad, nats=nohostport"})
	a.RegisterTCPDependencies("DEPENDENCIES")
	err := a.Config.Err()
	if err == nil || !strings.Contains(err.Error(), "bad") || !strings.Contains(err.Error(), "nohostport") {
		t.Fatalf("expected validation errors, got %v", err)
	}
	rep, _ := a.Health.Evaluate(t.Context())
	if _, ok := rep.Checks["postgres"]; !ok {
		t.Fatal("valid dependency not registered")
	}
}

func TestCLIVersionAndUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run("svc", []string{"version"}, &out, &errb, nil); code != 0 || !strings.Contains(out.String(), `"service":"svc"`) {
		t.Fatalf("version: code=%d out=%s", code, out.String())
	}
	if code := run("svc", []string{"bogus"}, &out, &errb, nil); code != 2 {
		t.Fatalf("unknown command code=%d", code)
	}
}

func TestCLICustomCommand(t *testing.T) {
	var out, errb bytes.Buffer
	var got []string
	cmd := Command{Name: "migrate", Summary: "apply migrations", Run: func(_ context.Context, env CommandEnv, args []string) int {
		got = args
		_, _ = fmt.Fprint(env.Stdout, "done")
		return 3
	}}
	if code := run("svc", []string{"migrate", "--dry-run"}, &out, &errb, nil, cmd); code != 3 {
		t.Fatalf("custom command code=%d", code)
	}
	if out.String() != "done" || len(got) != 1 || got[0] != "--dry-run" {
		t.Fatalf("out=%q args=%v", out.String(), got)
	}
	out.Reset()
	if code := run("svc", []string{"help"}, &out, &errb, nil, cmd); code != 0 || !strings.Contains(out.String(), "apply migrations") {
		t.Fatalf("help: code=%d out=%s", code, out.String())
	}
}

// A background task that calls Fail stops the serving service with status 1.
func TestFailStopsTheService(t *testing.T) {
	t.Setenv("BASTION_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("BASTION_METRICS_ADDR", "")
	t.Setenv("BASTION_DRAIN_DELAY", "0s")
	stopped := make(chan struct{})
	setup := func(a *App) error {
		a.Go(func(ctx context.Context) {
			a.Fail(errors.New("preflight failed"))
			<-ctx.Done()
			close(stopped)
		})
		return nil
	}
	var out, errb bytes.Buffer
	code := run("svc", []string{"serve"}, &out, &errb, setup)
	if code != 1 || !strings.Contains(out.String(), "preflight failed") {
		t.Fatalf("code=%d out=%s", code, out.String())
	}
	<-stopped
}

// On SIGTERM the drain functions run first, while background tasks keep
// running; the background tasks are cancelled once they returned.
func TestDrainRunsBeforeBackgroundTasksStop(t *testing.T) {
	t.Setenv("BASTION_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("BASTION_METRICS_ADDR", "")
	t.Setenv("BASTION_DRAIN_DELAY", "0s")
	started := make(chan struct{})
	var bgDuringDrain, drained atomic.Bool
	var bgCtx atomic.Value
	setup := func(a *App) error {
		a.Go(func(ctx context.Context) {
			bgCtx.Store(ctx)
			close(started)
			<-ctx.Done()
			if !drained.Load() {
				t.Error("background task cancelled before the drain ended")
			}
		})
		a.OnDrain(func(ctx context.Context) {
			bgDuringDrain.Store(bgCtx.Load().(context.Context).Err() == nil)
			time.Sleep(200 * time.Millisecond)
			drained.Store(true)
		})
		return nil
	}
	go func() {
		<-started
		time.Sleep(100 * time.Millisecond)
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}()
	var out, errb bytes.Buffer
	if code := run("svc", []string{"serve"}, &out, &errb, setup); code != 0 {
		t.Fatalf("code=%d out=%s", code, out.String())
	}
	if !drained.Load() || !bgDuringDrain.Load() {
		t.Fatalf("drained=%v, background running during the drain=%v", drained.Load(), bgDuringDrain.Load())
	}
}
