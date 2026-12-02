# Audit export integrations

Implemented as described in [ADR-0050](../adr/0050-audit-export.md): Loki, Elasticsearch, OpenSearch and Syslog over TLS, at-least-once delivery from the audit table, health in the console. NATS JetStream is a destination too ([ADR-0061](../adr/0061-audit-relay-to-jetstream.md)). A destination may present a client certificate (mutual TLS): paste its PEM chain and key in the destination's panel; the key goes to OpenBao and is never shown again. Sample Grafana dashboards (Loki, Elasticsearch/OpenSearch) and index templates for the monthly indices the events go to (`bastionos-audit-YYYY.MM`), with a 400-day lifecycle, are in [`deploy/observability/audit-export`](../../deploy/observability/audit-export/README.md). Still to do from this page: an OpenTelemetry route.

**Requirement:** default Community availability for basic secure log export.

**Retention.** Audit retention ([AUDIT-RETENTION](../deployment/AUDIT-RETENTION.md),
ADR-0063) never purges an event a destination has not received, whether
the destination is active, disabled or failing: delete a destination that
is no longer used, or it holds the purge.

## Destinations
- Grafana Loki via authenticated push interface or OpenTelemetry Collector.
- Elasticsearch (Elastic stack) via compatible bulk/API pipeline.
- OpenSearch via compatible bulk/API pipeline.
- RFC5424 Syslog over TLS as an additional transport.
- Consider an OTel Collector / Vector / Fluent Bit integration layer to avoid coupling gateways to vendor libraries; verify each destination's current format and authentication requirements.

## NATS JetStream

Each event is published on `bastion.audit.<org_id>.<domain>.<event>`
(for example `bastion.audit.<org>.auth.login.failed`), the envelope as
the message, its ID as `Nats-Msg-Id`. A batch counts as delivered once
the stream stored every event; without a stream that takes
`bastion.audit.>`, the destination fails and its backlog grows. Create
the stream first, for example:

```sh
nats stream add AUDIT --subjects 'bastion.audit.>' --storage file --replicas 3 \
  --retention limits --max-age 400d --dupe-window 2m --discard old --defaults
```

and give BastionOS a user that may publish on `bastion.audit.>` only
(user and password, token, or a `.creds` file pasted in the console).
The address is `tls://host:port`; `nats://` works on loopback only, or
with `BASTION_AUDIT_EXPORT_ALLOW_HTTP` on a development stack.

## Event streams
Separate structured and versioned streams for:
- login/session: success/failure, actor, tenant, IP, geo only where privacy justified, asset, gateway, protocol, duration, termination;
- SSH commands: normalized/fingerprinted command, policy match and decision, timing, result where observable;
- file transfers: SFTP/SCP upload/download, path metadata, bytes, checksum when allowed, status;
- SSH sharing: invitation, participant join/leave, control handover, termination;
- database: connection and query metadata, policy verdict, statement fingerprint, duration;
- OpenBao/secret lifecycle: checkout/rotation/revocation references, no secret values;
- admin changes and license-policy events.

## Delivery and reliability
- Use event IDs, timestamps in UTC, schema version, tenant isolation, correlation/session IDs and provenance.
- Local durable outbox/queue, bounded batching, retries with exponential backoff, dead-letter queues, backpressure, delivery dashboard and explicit loss alerts.
- At-least-once delivery with deduplication by event ID. Never silently lose security events.
- TLS verification, optional mTLS, per-destination auth in OpenBao, field-level redaction, retention and access controls.
- Audit immutability/tamper evidence with signed/hash-chained batches considered separately from log-shipping transport.
- Standard operational logs MUST NOT contain credentials, tokens, SQL secrets or raw session recordings.
- Provide sample Grafana dashboards, Elasticsearch/OpenSearch index mappings and retention templates.

## Acceptance
1. Connection, command, transfer, session-share and DB metadata events appear in configured destinations.
2. Outage of destination buffers events and resumes without silent loss within configured storage limits.
3. Duplicate deliveries have stable IDs for deduplication.
4. Logs redact secret material and honor tenant/retention policy.
5. UI shows health, backlog, last delivery, delivery failures.
