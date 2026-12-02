# ADR-0011: Audit pipeline, integrity and export

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
See [AUDIT-EXPORT](../integrations/AUDIT-EXPORT.md): structured versioned
streams, at-least-once delivery, no silent loss, tamper evidence, export to
Loki, Elasticsearch, OpenSearch and Syslog in Community.

## Decision
- Event envelope defined in [API-AND-EVENTS](../architecture/API-AND-EVENTS.md),
  JSON with a `schema` field (`bastionos.audit.<type>/v1`); JSON Schemas
  versioned in `api/events/`.
- Persistence: every audit event is stored in PostgreSQL (partitioned by
  month) and is the source for the UI.
- **Tamper evidence**: per organization, events are hash-chained
  (`prev_hash`, SHA-256 over the canonical bytes stored); every N events or
  T seconds a checkpoint is signed with an Ed25519 Transit key. A verification
  tool checks chains and checkpoints. This is evidence, not prevention.
- **Export**: a BastionOS exporter worker reads `AUDIT` with one durable
  JetStream consumer per destination, batches, retries with exponential
  backoff, dead-letters after a limit and exposes backlog, last delivery and
  failure metrics. Destinations: Loki push API, Elasticsearch and OpenSearch
  bulk APIs, RFC 5424 Syslog over TLS, and OTLP logs for any collector.
- Destination credentials live in OpenBao.

## Alternatives considered
- Delegate all export to Vector (MPL-2.0) or the OpenTelemetry Collector
  (Apache-2.0): good engines, but delivery guarantees, UI health and
  dead-lettering would sit outside the product. Supported via OTLP instead.

## Consequences
We own four exporter adapters and their compatibility tests (containers of
Loki, OpenSearch, Elasticsearch, rsyslog in CI).
