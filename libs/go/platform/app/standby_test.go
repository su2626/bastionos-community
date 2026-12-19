// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A standby is alive but not ready (ADR-0143), and the healthcheck
// command counts it healthy.
func TestServeStandby(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	a := newTestApp(map[string]string{"BASTION_HTTP_ADDR": addr})
	stop := a.ServeStandby()
	get := func(path string) (int, string) {
		t.Helper()
		resp, err := http.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := get("/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz %d", code)
	}
	for _, p := range []string{"/readyz", "/api/v1/whatever"} {
		if code, body := get(p); code != http.StatusServiceUnavailable || !strings.Contains(body, `"standby"`) {
			t.Fatalf("%s: %d %s", p, code, body)
		}
	}
	var errb bytes.Buffer
	if code := probe(addr, false, &errb); code != 0 {
		t.Fatalf("healthcheck of a standby: %d %s", code, errb.String())
	}
	if code := probe(addr, true, &errb); code != 1 {
		t.Fatalf("healthcheck --ready of a standby: %d", code)
	}
	stop()
	// The address is free for the service's own server.
	ln, err = net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("address not freed: %v", err)
	}
	_ = ln.Close()
}

// An instance that steps down stops taking work, lets what is open end
// with no time limit, then exits with status 1 to be started again.
func TestStepDownDrainsWithoutLimit(t *testing.T) {
	t.Setenv("BASTION_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("BASTION_METRICS_ADDR", "")
	t.Setenv("BASTION_DRAIN_DELAY", "0s")
	t.Setenv("BASTION_SHUTDOWN_TIMEOUT", "50ms")
	var drained atomic.Bool
	setup := func(a *App) error {
		a.Go(func(ctx context.Context) {
			a.StepDown(errors.New("another instance is active"))
			<-ctx.Done()
		})
		a.OnDrain(func(ctx context.Context) {
			// Longer than the shutdown timeout: a step-down has none.
			select {
			case <-time.After(300 * time.Millisecond):
				drained.Store(ctx.Err() == nil)
			case <-ctx.Done():
			}
		})
		return nil
	}
	var out, errb bytes.Buffer
	code := run("svc", []string{"serve"}, &out, &errb, setup)
	if code != 1 || !strings.Contains(out.String(), "another instance is active") {
		t.Fatalf("code=%d out=%s", code, out.String())
	}
	if !drained.Load() {
		t.Fatal("the drain was cut short")
	}
}

// An instance whose lease comes back while it steps down serves again
// instead of exiting (ADR-0149): readiness is ready again and the drain
// functions' context is cancelled; a later step-down drains again.
func TestResumeEndsTheStepDown(t *testing.T) {
	t.Setenv("BASTION_HTTP_ADDR", "127.0.0.1:0")
	t.Setenv("BASTION_METRICS_ADDR", "")
	t.Setenv("BASTION_DRAIN_DELAY", "0s")
	t.Setenv("BASTION_SHUTDOWN_TIMEOUT", "50ms")
	var drains, cancelled atomic.Int32
	var drainingThen, readyAgain atomic.Bool
	setup := func(a *App) error {
		a.OnDrain(func(ctx context.Context) {
			if drains.Add(1) == 1 {
				<-ctx.Done() // the first one waits until Resume
				cancelled.Add(1)
			}
		})
		a.Go(func(ctx context.Context) {
			a.StepDown(errors.New("lease lost"))
			for drains.Load() == 0 {
				time.Sleep(time.Millisecond)
			}
			drainingThen.Store(a.Health.Draining())
			a.Resume()
			for a.Health.Draining() {
				time.Sleep(time.Millisecond)
			}
			readyAgain.Store(cancelled.Load() == 1)
			// Lost again: this time the drain ends and the process exits.
			a.StepDown(errors.New("lease lost again"))
			<-ctx.Done()
		})
		return nil
	}
	var out, errb bytes.Buffer
	code := run("svc", []string{"serve"}, &out, &errb, setup)
	if code != 1 || drains.Load() != 2 || !drainingThen.Load() || !readyAgain.Load() {
		t.Fatalf("code=%d drains=%d draining=%v ready again=%v out=%s", code, drains.Load(),
			drainingThen.Load(), readyAgain.Load(), out.String())
	}
	if !strings.Contains(out.String(), "serving again") || !strings.Contains(out.String(), "lease lost again") {
		t.Fatalf("log: %s", out.String())
	}
}
