// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package server

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/health"
)

func TestRunDrainsThenStops(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	reg := health.NewRegistry(time.Second, logger)
	mux := http.NewServeMux()
	mux.Handle("/readyz", reg.ReadinessHandler())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + ln.Addr().String() + "/readyz"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{Handler: mux, Health: reg, Listener: ln, Logger: logger,
			DrainDelay: 300 * time.Millisecond, ShutdownTimeout: time.Second})
	}()

	resp := mustGet(t, url)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("before shutdown: %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("security headers missing")
	}

	cancel()
	time.Sleep(100 * time.Millisecond) // inside the drain window
	resp = mustGet(t, url)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("during drain: %d, want 503", resp.StatusCode)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
}

func mustGet(t *testing.T, url string) *http.Response {
	t.Helper()
	resp, err := http.Get(url) // #nosec G107 -- test URL
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp
}
