# ADR-0061: Audit events relayed to NATS JetStream

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0021](0021-audit-event-store.md) (the audit table is the
  durable record, a relay reads it in order), [ADR-0050](0050-audit-export.md)
  (export destinations, cursors, leases, health),
  [API-AND-EVENTS §6](../architecture/API-AND-EVENTS.md) (subjects)

## Context

EP-AUD-03 planned a relay of the audit events to NATS JetStream, on
`bastion.audit.<org_id>.<domain>.<event>`, for consumers that read a
stream rather than a log platform: a SIEM connector, an alerting job, a
data pipeline, another region. ADR-0050 already delivers the events to
Loki, Elasticsearch, OpenSearch and Syslog without loss, from the audit
table, with a cursor per destination and organization. The STATUS row of
audit still said "JetStream relay with EP-AUD-03".

## Decision

- **A kind of export destination, not a second mechanism.** JetStream is
  a fifth kind (`jetstream`) beside the four of ADR-0050. It reuses
  everything they have: the table as outbox, the cursor advanced only
  after the batch is accepted, one replica at a time by lease, the
  backoff, the backlog and health in the console, the `failing` and
  `recovered` audit events, the filters by organization and category, the
  secret in OpenBao, the test event.
- **Subjects.** `bastion.audit.<org_id>.<name>`, where the name is the
  event's schema without `bastionos.audit.` and its version, each part a
  token (`bastion.audit.<org>.auth.login.failed`). The envelope is the
  message, unchanged (its hash still verifies), as JSON. Headers:
  `Nats-Msg-Id` (the event ID), `Bastion-Schema`, `Bastion-Org`,
  `Bastion-Seq`.
- **Accepted means stored.** A batch is published asynchronously and
  counts as delivered once JetStream acknowledged every event: the stream
  stored it, or found it a duplicate. An event no stream takes (no
  responders) fails the batch, so a stream missing or misconfigured is a
  failing destination with its backlog, never a silent loss.
- **Deduplicated by the stream.** `Nats-Msg-Id` lets the stream drop a
  second delivery within its duplicate window (2 minutes by default); a
  consumer drops later ones by event ID, as with Loki and Syslog.
- **The stream belongs to the operator.** BastionOS does not create or
  change streams: the operator creates one that takes `bastion.audit.>`
  (named `AUDIT`, three replicas, file storage, retention and limits of
  their choosing), and gives BastionOS a user allowed to publish on
  `bastion.audit.>` and nothing else.
- **Transport and credentials.** `tls://host:port`, certificates verified
  (the destination's own when given); `nats://` only on loopback, or with
  `BASTION_AUDIT_EXPORT_ALLOW_HTTP` for development. Authentication: none,
  user and password, token, or a NATS credentials file (user JWT and NKey
  seed, new `creds` authentication, migration 0051), kept in OpenBao.

## Consequences

- The installation's NATS (Compose, Helm) is not used by default: an
  administrator adds a JetStream destination, pointing at it or at
  another NATS.
- Gateways still report to the control plane, which writes the audit
  table; they do not publish to JetStream themselves. The table stays the
  single record, so the hash chain and signed checkpoints (ADR-0054)
  cover what JetStream carries.
- A stream with a short retention loses events once consumed or expired:
  that is the operator's choice, as with any destination; the audit table
  keeps them.
- Tested against an embedded NATS server of the version Compose runs
  (2.14.10): stored once on the right subject, a batch sent twice stored
  once, a wrong token and a missing stream refused, an outage that only
  grows the backlog.
