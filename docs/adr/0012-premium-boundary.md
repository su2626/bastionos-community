# ADR-0012: Community / Premium boundary and module integration

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
Core security must never depend on a subscription. The updated specs state
that SSO (OIDC/SAML), LDAP/AD sync, group mapping, MFA, unlimited assets and
basic export are Community. The charter lists "temporary JIT access" in core
while the premium repo sells "Access Workflow and JIT".

## Decision
- **Community (core)**: everything in the core specifications, including
  time-bound access policies (start/end dates, self-expiring grants created
  by an administrator), and the command-policy **approval** action with a
  single approver from the policy's scope, as required by
  [SSH-AUDIT-AND-SESSION-CONTROL](../features/SSH-AUDIT-AND-SESSION-CONTROL.md)
  (permit, deny, alert or approval). Self-service access requests are **not**
  in core.
- **Premium Access Workflow**: self-service access requests, multi-stage and
  conditional approval chains (for access and for commands), delegation and
  escalation, ITSM/ChatOps integrations. It extends the core approval action;
  it never replaces it, and its absence leaves core approval working.
- **Integration mechanism**: premium modules are separate services and images
  (`bastionos-premium/services/<module>`) that use only:
  1. the public REST API (`/api/v1`, OpenAPI) with a dedicated service
     identity,
  2. versioned internal gRPC extension points published by core
     (`api/proto/bastionos/ext/v1`), for example an approval hook,
  3. versioned NATS subjects and event schemas.
- Core exposes **extension points that are no-ops when no module is
  registered**, so the absence or expiry of a module never blocks access.
- Core decides module enablement through the license verifier; a module that
  is disabled stays deployed but rejects new premium actions.

## Alternatives considered
- Go `plugin` package: same toolchain/version coupling, Linux only, fragile.
- Build tags compiling premium into core images: private code in images
  everyone downloads; harder licensing boundary.
- WASM plugins: interesting sandbox, immature for this use.

## Consequences
Core must design stable extension contracts early (P1). Premium modules can
be released on their own cadence.
