// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package telemetry provides Prometheus metrics and OpenTelemetry tracing
// for every BastionOS service (EP-PLAT-02).
//
// Metrics are served on a dedicated listener (BASTION_METRICS_ADDR, default
// :9090), never on the public HTTP port. Labels only carry bounded values:
// the matched route pattern, never the raw path, so identifiers and user
// input never reach the metrics backend and cardinality stays bounded.
package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/su2626/bastionos/libs/go/platform/health"
	"github.com/su2626/bastionos/libs/go/platform/version"
)

// Namespace prefixes every BastionOS metric.
const Namespace = "bastionos"

// Metrics is a service's metric registry with the standard collectors.
type Metrics struct {
	// Registry accepts service-specific collectors.
	Registry *prometheus.Registry

	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
	inflight prometheus.Gauge
	ready    *prometheus.GaugeVec
}

// NewMetrics returns a registry with Go runtime, process, build and HTTP
// server metrics for the named service.
func NewMetrics(service string) *Metrics {
	reg := prometheus.NewRegistry()
	info := version.Get(service)
	m := &Metrics{
		Registry: reg,
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: Namespace, Subsystem: "http", Name: "requests_total",
			Help: "HTTP requests served, by method, route pattern and status code.",
		}, []string{"method", "route", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: Namespace, Subsystem: "http", Name: "request_duration_seconds",
			Help:    "HTTP request latency, by method and route pattern.",
			Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
		}, []string{"method", "route"}),
		inflight: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: Namespace, Subsystem: "http", Name: "requests_in_flight",
			Help: "HTTP requests being served.",
		}),
		ready: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: Namespace, Name: "readiness_check",
			Help: "Result of the last readiness evaluation per check (1 ok, 0 failed).",
		}, []string{"check"}),
	}
	build := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: Namespace, Name: "build_info",
		Help:        "Build information; always 1.",
		ConstLabels: prometheus.Labels{"service": service, "version": info.Version, "commit": info.Commit, "go_version": info.GoVersion},
	})
	build.Set(1)
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		build, m.requests, m.duration, m.inflight, m.ready,
	)
	return m
}

// ObserveHealth exports each readiness evaluation of h.
func (m *Metrics) ObserveHealth(h *health.Registry) {
	h.Observe(func(rep health.Report) {
		for name, st := range rep.Checks {
			v := 0.0
			if st == health.StatusOK {
				v = 1
			}
			m.ready.WithLabelValues(name).Set(v)
		}
	})
}

// Instrument records request count, latency and in-flight requests for
// next. It must wrap the http.ServeMux itself so that the matched pattern
// (Request.Pattern) is known once the request has been served.
func (m *Metrics) Instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		m.inflight.Inc()
		defer m.inflight.Dec()
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(sw, r)
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		method := normalizeMethod(r.Method)
		m.requests.WithLabelValues(method, route, strconv.Itoa(sw.code)).Inc()
		m.duration.WithLabelValues(method, route).Observe(time.Since(start).Seconds())
	})
}

// normalizeMethod bounds the method label: arbitrary client-chosen methods
// would otherwise create unbounded series.
func normalizeMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	}
	return "OTHER"
}

type statusWriter struct {
	http.ResponseWriter
	code        int
	wroteHeader bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.code, w.wroteHeader = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.wroteHeader = true
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Handler serves the registry in the Prometheus exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{
		Registry:          m.Registry,
		EnableOpenMetrics: true,
		Timeout:           10 * time.Second,
	})
}

// Serve exposes GET /metrics on addr until ctx is cancelled. The listener is
// opened by the caller (Listen) so that a bad address fails the start.
func (m *Metrics) Serve(ctx context.Context, ln net.Listener, logger *slog.Logger) {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m.Handler())
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	logger.Info("metrics listener", "addr", ln.Addr().String())
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("metrics listener stopped", "error", err.Error())
	}
}
