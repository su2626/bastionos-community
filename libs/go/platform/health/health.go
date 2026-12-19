// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package health implements liveness and readiness probes.
//
// Liveness (/healthz) only says that the process can serve HTTP. Readiness
// (/readyz) says the instance should receive traffic: every required check
// passes and the instance is not draining. A degraded check is reported in
// the same way but leaves the instance ready: it watches a service that
// every replica shares and that only some features need (OpenBao, object
// storage, NATS), whose loss would otherwise take every replica out of the
// load balancer at once and turn a partial outage into a full one
// (ADR-0048). Responses never include error details, addresses or secrets;
// failures are logged server-side instead.
package health

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// CheckFunc returns nil when the dependency is usable.
type CheckFunc func(ctx context.Context) error

// Status values reported per check.
const (
	StatusOK     = "ok"
	StatusFailed = "failed"
)

type check struct {
	fn       CheckFunc
	degraded bool
}

// Registry holds readiness checks and the draining state.
type Registry struct {
	mu       sync.RWMutex
	checks   map[string]check
	timeout  time.Duration
	draining atomic.Bool
	logger   *slog.Logger
	observer atomic.Pointer[func(Report)]
}

// Observe registers fn to receive every readiness report, for example to
// export it as metrics. fn must be fast and must not block.
func (r *Registry) Observe(fn func(Report)) { r.observer.Store(&fn) }

// NewRegistry returns a Registry whose checks each run with the given timeout.
func NewRegistry(timeout time.Duration, logger *slog.Logger) *Registry {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Registry{checks: map[string]check{}, timeout: timeout, logger: logger}
}

// Register adds or replaces a named readiness check: the instance is not
// ready while it fails.
func (r *Registry) Register(name string, fn CheckFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = check{fn: fn}
}

// RegisterDegraded adds or replaces a named check whose failure is
// reported (status "degraded", the check "failed") without making the
// instance unready. Use it for a shared service that only some features
// need: the features that need it fail on their own, the others go on.
func (r *Registry) RegisterDegraded(name string, fn CheckFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checks[name] = check{fn: fn, degraded: true}
}

// SetDraining marks the instance as draining: readiness fails from now on.
func (r *Registry) SetDraining() { r.draining.Store(true) }

// ClearDraining ends draining: an instance that stepped down serves again
// (ADR-0149).
func (r *Registry) ClearDraining() { r.draining.Store(false) }

// Draining reports whether the instance is draining.
func (r *Registry) Draining() bool { return r.draining.Load() }

// Report is the JSON body of /readyz. Status is "ready", "degraded" (only
// degraded checks fail), "not_ready" or "draining".
type Report struct {
	Status string            `json:"status"`
	Checks map[string]string `json:"checks"`
}

// Evaluate runs every check concurrently and returns the report and whether
// the instance is ready.
func (r *Registry) Evaluate(ctx context.Context) (Report, bool) {
	r.mu.RLock()
	names := make([]string, 0, len(r.checks))
	for n := range r.checks {
		names = append(names, n)
	}
	sort.Strings(names)
	fns := make([]check, len(names))
	for i, n := range names {
		fns[i] = r.checks[n]
	}
	r.mu.RUnlock()

	results := make([]error, len(names))
	var wg sync.WaitGroup
	for i := range names {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, r.timeout)
			defer cancel()
			results[i] = runCheck(cctx, fns[i].fn)
		}(i)
	}
	wg.Wait()

	rep := Report{Status: "ready", Checks: make(map[string]string, len(names))}
	ready, degraded := true, false
	for i, n := range names {
		if results[i] != nil {
			if fns[i].degraded {
				degraded = true
			} else {
				ready = false
			}
			rep.Checks[n] = StatusFailed
			r.logger.Warn("readiness check failed", "check", n, "degraded_only", fns[i].degraded, "error", results[i].Error())
		} else {
			rep.Checks[n] = StatusOK
		}
	}
	switch {
	case r.Draining():
		ready = false
		rep.Status = "draining"
	case !ready:
		rep.Status = "not_ready"
	case degraded:
		rep.Status = "degraded"
	}
	if fn := r.observer.Load(); fn != nil {
		(*fn)(rep)
	}
	return rep, ready
}

func runCheck(ctx context.Context, fn CheckFunc) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = errPanic
		}
	}()
	return fn(ctx)
}

type constError string

func (e constError) Error() string { return string(e) }

const errPanic = constError("check panicked")

// LivenessHandler serves /healthz.
func LivenessHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": StatusOK})
	})
}

// ReadinessHandler serves /readyz.
func (r *Registry) ReadinessHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rep, ready := r.Evaluate(req.Context())
		code := http.StatusOK
		if !ready {
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, rep)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
