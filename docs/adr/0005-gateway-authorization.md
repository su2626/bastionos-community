# ADR-0005: Gateway authorization and credential delivery

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
Gateways must enforce central policy, never accept untrusted asset choices,
fail closed and never disclose target credentials to users.

## Decision
- Gateways call the control plane over **gRPC with mTLS** (internal CA issued
  by OpenBao PKI or cert-manager) for `AuthenticateUser`,
  `AuthorizeConnection` and `ReportSession` RPCs.
- `AuthorizeConnection` returns a **decision**: decision ID, principal,
  resolved asset and account (by ID, not by user-supplied hostname), allowed
  actions (connect, upload, download, copy/paste, share), command policy set
  version, expiry, recording requirement, and an **OpenBao response-wrapped
  token** (single use, TTL ≤ 60 s) containing the credential.
- The gateway unwraps the token with its own OpenBao identity, which is
  allowed to call `sys/wrapping/lookup` and `sys/wrapping/unwrap` only. It
  looks the token up first and refuses one whose creation path is not the
  expected secret, or whose TTL exceeds 60 s (amended 2026-11-17 with
  EP-SEC-03). Credentials stay in memory and
  are zeroed after use where the language allows.
- Web terminal: the UI obtains a one-time **connection ticket** (random
  256-bit, stored hashed in Valkey, TTL 30 s, bound to user session and
  decision) and presents it on the WSS upgrade to the gateway.
  *Amended by [ADR-0026](0026-web-terminal.md): the ticket is stored
  hashed in PostgreSQL (tenant table under row-level security), sent in
  the first WebSocket message, and the decision is made when the gateway
  redeems it.*
- Long sessions are re-authorized when the decision expires; revocation
  messages (`bastion.ctl.session.<id>.terminate`) end sessions immediately.
  *As implemented: a decision expires no later than the earliest
  `valid_until` of the policies that allow it, and the answer to the
  gateway's heartbeat ends a session whose policy or module grant was
  deleted, disabled or ended (next heartbeat), or that the decision, made
  again every 30 s, no longer allows.*
- If the control plane or OpenBao is unreachable, **new** connections are
  refused; established sessions continue until decision expiry (default
  8 h, configurable) unless explicitly revoked.

## Amendment (2026-11-17, EP-SSH-01)
- Transport: **JSON over HTTP on the internal mTLS listener** of EP-PLAT-04
  instead of gRPC. The listener, its certificates and the peer identity
  checks already exist; a second RPC stack (protobuf toolchain, gRPC
  interceptors for tracing and metrics) bought nothing for a handful of
  low-rate calls. The operations are those of the decision above:
  sign-in (`login`, `mfa`, `logout`), `connections` (the decision) and
  connection state reports. Defined in
  [SSH-GATEWAY](../features/SSH-GATEWAY.md) §2.
- `AuthenticateUser` opens an ordinary control plane session for the user,
  so the gateway path gets the same lockout, rate limits, second factor
  and audit trail as the web console.
- Target host keys are trusted on first use and pinned per asset.

## Alternatives considered
- Self-contained signed JWT grants verified offline by gateways: no round
  trip, but revocation is weak and credentials would still need another path.
- Gateways with broad OpenBao read access: one compromised gateway exposes
  every credential.

## Consequences
The control plane holds credential read access and is therefore the most
sensitive component; it is hardened and audited accordingly. Gateway
latency at connect time includes two round trips (CP + OpenBao).
