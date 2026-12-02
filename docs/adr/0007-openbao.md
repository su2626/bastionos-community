# ADR-0007: OpenBao as the mandatory secrets and crypto backend

- Status: Accepted (2026-11-17); extended by [ADR-0018](0018-customer-managed-openbao.md)
- Date: 2026-11-17

## Context
The charter makes OpenBao mandatory from the foundations: KV v2, Transit,
machine auth, least-privilege policies, injection into gateways, rotation,
revocation, audit, HA, backup/restore and safe outage handling.

## Decision
- OpenBao (MPL-2.0) is a **required** dependency; BastionOS refuses to start
  in production mode without a reachable, unsealed OpenBao and a valid
  machine identity. Dev mode in Compose only.
- Engines: KV v2 for account secrets; Transit for envelope encryption of
  recordings (`datakey`) and Ed25519 signing of audit checkpoints; SSH engine
  for short-lived certificates (optional per asset); database engine for
  dynamic credentials (optional per asset); PKI optionally for internal mTLS.
- Auth: Kubernetes auth in Helm, AppRole in Compose (secret ID delivered by a
  one-time bootstrap, never in the Compose file). One role and policy per
  component, policies versioned in `deploy/openbao/policies/` and tested in CI.
- PostgreSQL stores secret **references** (mount, path, version), never values.
- OpenBao audit devices enabled (file or socket) and their stream joined to
  BastionOS audit by request ID.
- Outage: new credential-requiring connections fail closed with
  `SECRETS_UNAVAILABLE`; established sessions continue; health is `degraded`.
- Client: the official OpenBao Go API client (MPL-2.0, used unmodified as a
  library), behind an internal interface to allow testing.

## Alternatives considered
- HashiCorp Vault: BUSL licence since 2023, not acceptable for a redistributed
  commercial product without a commercial agreement.
- Storing encrypted secrets in PostgreSQL with an application key: weak key
  management, no audit, reinvents a vault.
- Cloud KMS only: excludes on-premises and air-gapped customers.

## Consequences
Customers must run OpenBao HA (3 or 5 nodes) for production; the Helm chart
documents an external OpenBao and does not embed a production OpenBao.
MPL-2.0 file-level copyleft applies only if we modify OpenBao files.
