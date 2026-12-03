// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package telemetry

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/su2626/bastionos/libs/go/platform/health"
)

const orgID = "0193a9b0-6c1e-7cc4-9a51-2f3c8d7e1a42"

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scrape: %d", rec.Code)
	}
	return rec.Body.String()
}

func testMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orgs/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	mux.HandleFunc("/healthz", func(http.ResponseWriter, *http.Request) {})
	return mux
}

func TestMetricsUseRoutePatternsNotPaths(t *testing.T) {
	m := NewMetrics("test")
	h := m.Instrument(testMux())
	for _, req := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "/orgs/"+orgID, nil),
		httptest.NewRequest(http.MethodGet, "/secret-"+orgID, nil),
		httptest.NewRequest("BREW", "/orgs/"+orgID, nil),
	} {
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	out := scrape(t, m)
	for _, want := range []string{
		`bastionos_http_requests_total{code="418",method="GET",route="GET /orgs/{id}"} 1`,
		`bastionos_http_requests_total{code="404",method="GET",route="unmatched"} 1`,
		`method="OTHER"`,
		`bastionos_build_info{`,
		`go_goroutines`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, orgID) || strings.Contains(out, "BREW") {
		t.Fatal("metrics contain request data")
	}
}

func TestReadinessMetrics(t *testing.T) {
	m := NewMetrics("test")
	reg := health.NewRegistry(0, slog.New(slog.DiscardHandler))
	m.ObserveHealth(reg)
	reg.Register("db", func(context.Context) error { return nil })
	reg.Register("nats", func(context.Context) error { return context.DeadlineExceeded })
	reg.Evaluate(t.Context())
	out := scrape(t, m)
	if !strings.Contains(out, `bastionos_readiness_check{check="db"} 1`) || !strings.Contains(out, `bastionos_readiness_check{check="nats"} 0`) {
		t.Fatalf("readiness metrics:\n%s", out)
	}
}

func withRecorder(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTracerProvider(prevTP); otel.SetTextMapPropagator(prevProp) })
	return rec
}

const parentTrace = "4bf92f3577b34da6a3ce929d0e0e4736"

func tracedRequest(path string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set("traceparent", "00-"+parentTrace+"-00f067aa0ba902b7-01")
	return r
}

func TestPublicListenerDoesNotTrustIncomingTraceContext(t *testing.T) {
	rec := withRecorder(t)
	TraceServer(testMux(), "test", true).ServeHTTP(httptest.NewRecorder(), tracedRequest("/orgs/"+orgID))
	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("%d spans", len(spans))
	}
	s := spans[0]
	if s.SpanContext().TraceID().String() == parentTrace {
		t.Fatal("public request joined the caller's trace")
	}
	if len(s.Links()) != 1 || s.Links()[0].SpanContext.TraceID().String() != parentTrace {
		t.Fatalf("missing link to the caller's trace: %+v", s.Links())
	}
	if s.Name() != "GET /orgs/{id}" {
		t.Fatalf("span name %q", s.Name())
	}
}

func TestInternalListenerContinuesTrace(t *testing.T) {
	rec := withRecorder(t)
	TraceServer(testMux(), "test", false).ServeHTTP(httptest.NewRecorder(), tracedRequest("/orgs/"+orgID))
	spans := rec.Ended()
	if len(spans) != 1 || spans[0].SpanContext().TraceID().String() != parentTrace {
		t.Fatalf("internal request did not continue the trace: %v", spans)
	}
}

func TestProbesAreNotTraced(t *testing.T) {
	rec := withRecorder(t)
	TraceServer(testMux(), "test", true).ServeHTTP(httptest.NewRecorder(), tracedRequest("/healthz"))
	if n := len(rec.Ended()); n != 0 {
		t.Fatalf("%d spans for a probe", n)
	}
}

func TestLogHandlerAddsTraceIDs(t *testing.T) {
	rec := withRecorder(t)
	var buf bytes.Buffer
	logger := slog.New(LogHandler(slog.NewJSONHandler(&buf, nil))).With("service", "test")
	ctx, span := otel.Tracer("t").Start(t.Context(), "op")
	logger.InfoContext(ctx, "inside")
	span.End()
	logger.Info("outside")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	tid := rec.Ended()[0].SpanContext().TraceID().String()
	if !strings.Contains(lines[0], `"trace_id":"`+tid+`"`) || !strings.Contains(lines[0], `"span_id":`) {
		t.Fatalf("no trace id: %s", lines[0])
	}
	if strings.Contains(lines[1], "trace_id") {
		t.Fatalf("trace id without a span: %s", lines[1])
	}
}

func TestTracingEnabled(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	cases := []struct {
		env  func(string) string
		want bool
	}{
		{env(), false},
		{env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318"), true},
		{env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://collector:4318/v1/traces"), true},
		{env("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318", "OTEL_SDK_DISABLED", "TRUE"), false},
	}
	for i, c := range cases {
		if got := TracingEnabled(c.env); got != c.want {
			t.Errorf("case %d: %v", i, got)
		}
	}
}
