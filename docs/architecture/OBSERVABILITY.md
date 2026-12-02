# Observability: metrics and traces

Status: **implemented** (EP-PLAT-02). Library: `libs/go/platform/telemetry`.
Every Go component (control plane, SSH gateway, database gateway) gets the
same metrics and tracing behaviour from `app.Main`; nothing has to be wired
per service.

## 1. Prometheus metrics

- Served on a **dedicated listener**, `BASTION_METRICS_ADDR` (default
  `:9090`, empty disables it), at `GET /metrics`. It is never exposed on the
  API port (8080), not published by Docker Compose, and in Kubernetes only
  the namespaces matching `observability.metrics.scraperNamespaceSelector`
  may reach it (NetworkPolicy).
- Standard series, all prefixed `bastionos_`:

  | Metric | Type | Labels |
  |---|---|---|
  | `bastionos_http_requests_total` | counter | `method`, `route`, `code` |
  | `bastionos_http_request_duration_seconds` | histogram | `method`, `route` |
  | `bastionos_http_requests_in_flight` | gauge | — |
  | `bastionos_readiness_check` | gauge (1 ok, 0 failed) | `check` |
  | `bastionos_build_info` | gauge (always 1) | `service`, `version`, `commit`, `go_version` |

  plus the Go runtime (`go_*`) and process (`process_*`) collectors.
- **Labels never carry request data.** `route` is the matched route pattern
  (`GET /api/v1/`, `GET /readyz`, …) or `unmatched`, never the raw path, so
  organization IDs, user names or injected strings cannot reach the metrics
  backend and cardinality stays bounded. Unknown HTTP methods are reported
  as `OTHER` (tested).
- `bastionos_readiness_check` reflects the last readiness evaluation (the
  `/readyz` probes), so alerting sees which dependency failed without
  running checks on every scrape.
- Services register their own collectors on `App.Metrics.Registry`.

Kubernetes: one `<release>-bastionos-<component>-metrics` Service per Go
component, and an optional `ServiceMonitor`
(`observability.metrics.serviceMonitor.enabled`, needs the Prometheus
Operator CRDs).

## 2. OpenTelemetry traces

- Configured with the **standard OpenTelemetry environment variables**;
  tracing is exported only when `OTEL_EXPORTER_OTLP_ENDPOINT` (or
  `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) is set and `OTEL_SDK_DISABLED` is not
  `true`. Export uses OTLP/HTTP; the sampler comes from
  `OTEL_TRACES_SAMPLER`/`OTEL_TRACES_SAMPLER_ARG` (Helm default:
  `parentbased_traceidratio`, 10%).
- Server spans are named after the matched route pattern, never the raw
  path. The probe endpoints (`/healthz`, `/readyz`, `/version`) are not traced.
- **Trust boundary.** Only the W3C `traceparent` header is propagated;
  baggage is not, because it is free-form caller data that would be
  forwarded to every component.
  - On the **public** API port, an incoming `traceparent` is never used as a
    parent: the request starts a new trace that *links* to the caller's. An
    internet client can therefore neither join our traces nor force
    sampling (tested).
  - On the **internal mTLS** listener, callers are authenticated components:
    their trace is continued. Gateways' calls to the control plane carry
    the trace context (`mtls.HTTPClient`).
- Logs written with a context that holds a span get `trace_id` and
  `span_id` attributes, so logs and traces can be joined.
- Secrets: the OTLP exporter must not need a token in an environment
  variable. Send to a collector on the cluster network, or use TLS client
  certificates through `OTEL_EXPORTER_OTLP_CERTIFICATE`,
  `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE` and
  `OTEL_EXPORTER_OTLP_CLIENT_KEY` (file paths). - Span attributes follow the OpenTelemetry HTTP conventions: method,
  `url.path`, status code, `client.address` and `user_agent.original` are
  recorded; query strings, headers (including `Authorization` and cookies)
  and bodies never are (verified against an OTLP sink). Paths may therefore
  carry resource identifiers, so a secret must never be part of a URL:
  credentials and tokens travel in headers or bodies only. Trace backends hold operational data and
  must be access-controlled like logs.

## 3. Configuration summary

| Variable | Default | Meaning |
|---|---|---|
| `BASTION_METRICS_ADDR` | `:9090` | Metrics listener; empty disables |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | unset | OTLP/HTTP collector; unset disables trace export |
| `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | `parentbased_always_on` (SDK default) | Sampling |
| `OTEL_SDK_DISABLED` | `false` | Disables tracing entirely |

Helm: `observability.metrics.*` and `observability.tracing.*` in
`values.yaml`.
