# ADR-0008: NATS JetStream with a transactional outbox

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
Audit events must never be silently lost; gateways produce high-volume
session events; control messages (terminate, share) must reach the gateway
holding a session.

## Decision
- **NATS JetStream** (Apache-2.0) is the event bus. Streams: `AUDIT`
  (file storage, replicas 3 in HA, retention by limits), `SESSION` (live
  session events), `CTL` (core NATS, no persistence, for control messages).
- Control-plane audit events are first written to an **outbox table** in the
  same PostgreSQL transaction as the change, then relayed to JetStream by a
  relay worker with leader election. Gateways publish directly to JetStream
  with publish acknowledgements and a bounded on-disk spool when NATS is
  unavailable.
- Event IDs are UUIDv7; consumers deduplicate by ID (JetStream `Nats-Msg-Id`
  header plus consumer-side idempotency).
- Subject naming: `bastion.<stream>.<org_id>.<domain>.<event>`.

## Alternatives considered
- Kafka: heavier to operate, poor fit for small self-hosted installs.
- PostgreSQL only (LISTEN/NOTIFY): no durable fan-out at volume.
- Redis/Valkey streams: weaker durability story for audit.

## Consequences
One more stateful component to operate (3 nodes in HA). Degraded-mode policy
when the spool fills is configurable: block new sessions (default) or allow
with alert.
