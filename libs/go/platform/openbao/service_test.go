// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package openbao

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/app"
	"github.com/su2626/bastionos/libs/go/platform/config"
)

func TestUnreachable(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{&url.Error{Op: "Put", URL: "https://bao:8200", Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}, true},
		{context.DeadlineExceeded, true},
		{&StatusError{Code: 503}, true},
		{&StatusError{Code: 500}, true},
		{&StatusError{Code: 429}, true},
		{fmt.Errorf("openbao login: %w", &StatusError{Code: 400}), false},
		{&StatusError{Code: 403}, false},
		{fmt.Errorf("%w: cannot read AppRole secret_id file", errCredentials), false},
		{&PreflightError{}, false},
	} {
		if got := Unreachable(tc.err); got != tc.want {
			t.Errorf("Unreachable(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// setupEnv is the environment of a service whose OpenBao is f.
func setupEnv(t *testing.T, f *fakeBao, secretID string) *app.App {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	rid, sid := filepath.Join(dir, "rid"), filepath.Join(dir, "sid")
	_ = os.WriteFile(rid, []byte("rid"), 0o600)
	_ = os.WriteFile(sid, []byte(secretID), 0o600)
	env := map[string]string{
		"BASTION_OPENBAO_ADDR": srv.URL, "BASTION_OPENBAO_ALLOW_HTTP": "true",
		"BASTION_OPENBAO_NAMESPACE": "security/pam", "BASTION_OPENBAO_AUTH_METHOD": "approle",
		"BASTION_OPENBAO_AUTH_ROLE":            "bastionos-controlplane",
		"BASTION_OPENBAO_APPROLE_ROLE_ID_FILE": rid, "BASTION_OPENBAO_APPROLE_SECRET_ID_FILE": sid,
		"BASTION_OPENBAO_KV_MOUNT": "pam/kv", "BASTION_OPENBAO_TRANSIT_MOUNT": "pam/transit",
		"BASTION_OPENBAO_STARTUP_TIMEOUT": "3s",
	}
	cfg := config.NewWith(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if f.caps == nil {
		f.caps = grantAll("controlplane", Load(cfg))
	}
	return app.New("controlplane", cfg, config.LoadBase(cfg), slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func shortUnreachable(t *testing.T) {
	t.Helper()
	old := unreachableAtStart
	unreachableAtStart = 500 * time.Millisecond
	t.Cleanup(func() { unreachableAtStart = old })
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A replica that starts while OpenBao is out of reach starts degraded,
// then logs in, with its preflight check, once OpenBao is back (ADR-0057).
func TestSetupStartsDegradedWhileOpenBaoIsOutOfReach(t *testing.T) {
	shortUnreachable(t)
	f := &fakeBao{kvType: "kv", kvVersion: "2", down: true}
	a := setupEnv(t, f, "sid")
	start := time.Now()
	c, err := Setup(a, "controlplane")
	if err != nil || c == nil {
		t.Fatalf("Setup: %v, %v", c, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Setup waited %s, the whole startup timeout", d)
	}
	if c.Authenticated() {
		t.Fatal("authenticated while OpenBao is sealed")
	}
	if err := c.HealthCheck(t.Context()); !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("health check: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	refused := make(chan error, 1)
	done := make(chan struct{})
	go func() { c.run(ctx, func(err error) { refused <- err }); close(done) }()
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	waitFor(t, "a login after OpenBao is back", c.Authenticated)
	if err := c.HealthCheck(t.Context()); err != nil {
		t.Fatalf("after the login: %v", err)
	}
	c.mu.RLock()
	vetted := c.vet == nil
	c.mu.RUnlock()
	if !vetted {
		t.Fatal("the preflight check is still pending after a login")
	}
	select {
	case err := <-refused:
		t.Fatalf("refused: %v", err)
	default:
	}
	cancel()
	<-done
}

// The first token after a degraded start is checked before any use: a
// token that fails the preflight check is revoked, never installed, and
// the service is told to stop.
func TestDegradedStartRefusesATokenThatFailsThePreflight(t *testing.T) {
	shortUnreachable(t)
	f := &fakeBao{kvType: "kv", kvVersion: "2", down: true, caps: map[string][]string{}}
	a := setupEnv(t, f, "sid")
	c, err := Setup(a, "controlplane")
	if err != nil || c == nil {
		t.Fatalf("Setup: %v, %v", c, err)
	}
	refused := make(chan error, 1)
	done := make(chan struct{})
	go func() { c.run(t.Context(), func(err error) { refused <- err }); close(done) }()
	f.mu.Lock()
	f.down = false
	f.mu.Unlock()
	select {
	case err := <-refused:
		var pe *PreflightError
		if !errors.As(err, &pe) || len(pe.Report.Problems) == 0 {
			t.Fatalf("refusal: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the failed preflight check did not stop the client")
	}
	<-done
	if c.Authenticated() || c.api.Token() != "" {
		t.Fatal("a token that failed the preflight check was installed")
	}
	f.mu.Lock()
	revoked := f.revoked
	f.mu.Unlock()
	if !revoked {
		t.Fatal("the refused token was not revoked")
	}
}

// OpenBao that answers and refuses the identity still stops the start: no
// wait would change it.
func TestSetupStillFailsOnARefusedIdentity(t *testing.T) {
	shortUnreachable(t)
	f := &fakeBao{kvType: "kv", kvVersion: "2"}
	a := setupEnv(t, f, "wrong")
	c, err := Setup(a, "controlplane")
	if err == nil || c != nil {
		t.Fatalf("Setup with a wrong secret ID: %v, %v", c, err)
	}
	if Unreachable(err) {
		t.Fatalf("a refusal reported as out of reach: %v", err)
	}
}

// With OpenBao reachable, the preflight check still runs at start and a
// failure stops the start.
func TestSetupStillFailsAPreflightAtStart(t *testing.T) {
	f := &fakeBao{kvType: "kv", kvVersion: "2", caps: map[string][]string{}}
	a := setupEnv(t, f, "sid")
	if c, err := Setup(a, "controlplane"); err == nil || c != nil {
		t.Fatalf("Setup without capabilities: %v, %v", c, err)
	}
}

// An OpenBao that accepts connections and never answers (a paused
// container) delays the start by the window, not by the client timeout.
func TestSetupDoesNotWaitOnAnOpenBaoThatDoesNotAnswer(t *testing.T) {
	shortUnreachable(t)
	f := &fakeBao{kvType: "kv", kvVersion: "2", hang: make(chan struct{})}
	a := setupEnv(t, f, "sid")
	defer close(f.hang)
	start := time.Now()
	c, err := Setup(a, "controlplane")
	if err != nil || c == nil {
		t.Fatalf("Setup: %v, %v", c, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Setup waited %s on an OpenBao that does not answer", d)
	}
}
