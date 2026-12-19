// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/health"
	"github.com/su2626/bastionos/libs/go/platform/version"
)

// StatusStandby is the status /readyz reports while an instance waits on
// standby (ADR-0143).
const StatusStandby = "standby"

// ServeStandby serves the instance's health on its HTTP address while its
// setup waits on standby for its service's lease (ADR-0143): /healthz
// answers 200, so that it is not restarted; /readyz and every other path
// answer 503 "standby", so that load balancers, Kubernetes Services and
// keepalived leave it out. It returns the function that stops serving and
// frees the address for the service's own server. A failure to listen is
// logged: the standby then simply serves nothing.
func (a *App) ServeStandby() (stop func()) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", a.Base.HTTPAddr)
	if err != nil {
		a.Logger.Warn("standby health not served", "addr", a.Base.HTTPAddr, "error", err.Error())
		return func() {}
	}
	srv := &http.Server{Handler: StandbyHandler(a.Name), ReadHeaderTimeout: 5 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.Logger.Warn("standby health", "error", err.Error())
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-done
	}
}

// StandbyHandler is what ServeStandby serves.
func StandbyHandler(name string) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /healthz", health.LivenessHandler())
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(version.Get(name))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": StatusStandby, "checks": map[string]string{}})
	})
	return mux
}
