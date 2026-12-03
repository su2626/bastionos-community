// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package server runs an HTTP server with readiness-aware graceful shutdown.
//
// Shutdown sequence on context cancellation (SIGTERM):
//  1. readiness switches to "draining" so load balancers stop sending traffic;
//  2. the server keeps serving for DrainDelay;
//  3. http.Server.Shutdown waits up to ShutdownTimeout for in-flight requests.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/su2626/bastionos/libs/go/platform/health"
)

// Options configure Run.
type Options struct {
	Addr            string
	Handler         http.Handler
	Health          *health.Registry
	DrainDelay      time.Duration
	ShutdownTimeout time.Duration
	Logger          *slog.Logger
	// Listener, when set, is used instead of listening on Addr (tests).
	Listener net.Listener
}

// Run serves until ctx is cancelled, then drains and shuts down.
func Run(ctx context.Context, o Options) error {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	srv := &http.Server{
		Handler:           SecurityHeaders(o.Handler),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(o.Logger.Handler(), slog.LevelWarn),
	}
	ln := o.Listener
	if ln == nil {
		var err error
		var lc net.ListenConfig
		if ln, err = lc.Listen(ctx, "tcp", o.Addr); err != nil {
			return err
		}
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	o.Logger.Info("http server listening", "addr", ln.Addr().String())

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	o.Logger.Info("shutdown requested, draining", "drain_delay", o.DrainDelay.String())
	if o.Health != nil {
		o.Health.SetDraining()
	}
	if o.DrainDelay > 0 {
		time.Sleep(o.DrainDelay)
	}
	sctx, cancel := context.WithTimeout(context.Background(), o.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		o.Logger.Error("graceful shutdown incomplete", "error", err.Error())
		_ = srv.Close()
		return err
	}
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	o.Logger.Info("shutdown complete")
	return nil
}

// SecurityHeaders adds conservative headers to every response. The services
// expose JSON only, so a restrictive CSP is safe.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}
