// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"

	"github.com/su2626/bastionos/libs/go/platform/version"
)

// TracingEnabled reports whether the standard OpenTelemetry environment
// asks for trace export: an OTLP endpoint is set and the SDK is not
// disabled. Exporter settings (endpoint, TLS files, timeout, sampler) are
// read by the SDK from the standard OTEL_* variables.
func TracingEnabled(getenv func(string) string) bool {
	if strings.EqualFold(strings.TrimSpace(getenv("OTEL_SDK_DISABLED")), "true") {
		return false
	}
	return getenv("OTEL_EXPORTER_OTLP_ENDPOINT") != "" || getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") != ""
}

// SetupTracing installs the global tracer provider and the W3C trace
// context propagator. Without an OTLP endpoint it installs only the
// propagator, so trace context still flows through this service and every
// span is a cheap no-op. The returned function flushes and stops the
// exporter.
//
// Baggage is deliberately not propagated: it is free-form data chosen by
// the caller and would be forwarded to every downstream component.
func SetupTracing(ctx context.Context, service string, logger *slog.Logger) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.TraceContext{})
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) {
		logger.Warn("opentelemetry", "error", err.Error())
	}))
	if !TracingEnabled(os.Getenv) {
		return func(context.Context) error { return nil }, nil
	}
	exp, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, err
	}
	res, err := resource.Merge(resource.Default(), resource.NewWithAttributes(semconv.SchemaURL,
		semconv.ServiceName(service),
		semconv.ServiceVersion(version.Get(service).Version),
		semconv.ServiceNamespace("bastionos"),
	))
	if err != nil && !errors.Is(err, resource.ErrSchemaURLConflict) {
		return nil, err
	}
	// The sampler comes from OTEL_TRACES_SAMPLER / OTEL_TRACES_SAMPLER_ARG
	// (default parentbased_always_on).
	tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exp), sdktrace.WithResource(res))
	otel.SetTracerProvider(tp)
	logger.Info("opentelemetry tracing enabled")
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return tp.Shutdown(ctx)
	}, nil
}

// untraced are the operational endpoints probed every few seconds.
var untraced = map[string]bool{"/healthz": true, "/readyz": true, "/version": true}

// TraceServer wraps the handler of a listener. On a public listener
// (public = true) an incoming traceparent is not trusted as a parent: the
// request starts a new trace that links to it, so an internet client can
// neither join nor force-sample our traces. Internal listeners (mTLS
// between components) continue the caller's trace.
func TraceServer(next http.Handler, operation string, public bool) http.Handler {
	opts := []otelhttp.Option{
		otelhttp.WithFilter(func(r *http.Request) bool { return !untraced[r.URL.Path] }),
		// otelhttp calls the formatter again once the mux has matched a
		// pattern; raw paths would put identifiers in span names.
		otelhttp.WithSpanNameFormatter(spanName),
	}
	if public {
		opts = append(opts, otelhttp.WithPublicEndpointFn(func(*http.Request) bool { return true }))
	}
	return otelhttp.NewHandler(next, operation, opts...)
}

func spanName(_ string, r *http.Request) string {
	m := normalizeMethod(r.Method)
	if r.Pattern == "" {
		return m
	}
	return m + " " + strings.TrimPrefix(r.Pattern, r.Method+" ")
}

// TraceTransport propagates the trace context on outgoing requests and
// records client spans.
func TraceTransport(base http.RoundTripper) http.RoundTripper {
	return otelhttp.NewTransport(base,
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return "HTTP " + r.Method }))
}

// LogHandler adds trace_id and span_id to records logged with a context
// that carries a sampled span, so logs and traces can be correlated.
func LogHandler(h slog.Handler) slog.Handler { return traceLogHandler{h} }

type traceLogHandler struct{ slog.Handler }

func (h traceLogHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(slog.String("trace_id", sc.TraceID().String()), slog.String("span_id", sc.SpanID().String()))
	}
	return h.Handler.Handle(ctx, r)
}

func (h traceLogHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return traceLogHandler{h.Handler.WithAttrs(as)}
}

func (h traceLogHandler) WithGroup(name string) slog.Handler {
	return traceLogHandler{h.Handler.WithGroup(name)}
}
