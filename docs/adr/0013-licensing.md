# ADR-0013: License format and local verification

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
Control Center issues Ed25519-signed licenses verifiable offline, with `kid`,
format versions, rotation, offline root, revocation, grace period, air-gapped
support and seat packs; no asset cap; license outage must never affect core.

## Decision
- **Envelope**: a JSON document `{"format":"bastionos-license","v":1,
  "kid":"...","payload":"<base64url>","sig":"<base64url>"}`. The signature is
  Ed25519 (RFC 8032) over the exact bytes
  `"bastionos-license/v1\n" || payload_bytes`. We sign bytes, not
  re-serialized JSON, so no canonicalization ambiguity exists.
- **Payload** (JSON): `license_id`, `customer_id`, `edition`
  (`community|pro|business|enterprise`), `modules[]`,
  `included_privileged_users`, `seat_packs[] {sku, quantity, seats}`,
  `total_privileged_users`, `billing_cadence`, `not_before`, `not_after`,
  `grace_days`, `instance_binding` (optional installation ID), `issued_at`,
  `supersedes[]`. **No asset limit field.**
- **Trust registry**: a signed document listing operational `kid`s with
  their public keys, validity windows and revoked IDs, signed by an
  **offline root** Ed25519 key with a monotonic `version` (rollback
  protection). The root public key is compiled into the verifier. Registry
  updates ship with releases and as offline bundles.
- The verifier is a Go library in the core repository
  (`libs/go/license`), with a CLI for offline inspection. It returns
  entitlements; it never returns "deny login".
- Expiry: premium modules keep working for `grace_days` (default 30), then
  reject new premium actions; their data stays readable.
- **Seat overage (product owner decision, 2026-11-17):** a **7-day grace
  period**, then **limitation of premium modules only**. The product owner
  confirmed that Community core is never affected: core PAM, active
  sessions, MFA, audit, log export and break-glass access keep working for
  every user, consistent with the charter and the [engineering rules](../ENGINEERING-RULES.md). After the grace
  period, premium modules reject new premium actions (as on expiry) until
  the instance is back under its entitled seat count.
- Usage snapshot: counts of entitled human privileged users and assets,
  signed by an **instance key** generated at install time, exportable as a
  file for air-gapped sites.

## Alternatives considered
- JWS/JWT (EdDSA): standard, but flexible headers and library differences
  have a history of verification bugs; our narrow envelope reuses the same
  primitive with fewer options. May be revisited.
- X.509 certificates as licenses: heavy tooling for a simple claim set.

## Implementation (2026-11-18, EP-LIC-01)
The verifier is the standard-library-only module `libs/go/license`, with
`controlplane license inspect` as the offline CLI
([LICENSE-VERIFICATION](../features/LICENSE-VERIFICATION.md)). The compiled-in
root list stays empty until the offline root key exists: with no root, no
registry verifies and the installation runs Community.

EP-LIC-02 (2026-11-18): the control plane stores the license and its
registry (`installation_license`), verifies them at every read, counts
privileged seats locally and applies the 7-day seat overage rule to
premium modules only ([LICENSE-VERIFICATION](../features/LICENSE-VERIFICATION.md) §6).
An installation ID, created at install time, is what `instance_binding`
names.

## Consequences
The control-center repository owns the signer and the detailed format spec
(`docs/LICENSE-FORMAT.md`) with shared test vectors consumed by both repos.
