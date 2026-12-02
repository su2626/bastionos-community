# ADR-0002: Modular control plane and independent gateways

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
The charter asks for a modular control plane with independent gateways
"rather than a premature multiplication of microservices". Gateways have very
different scaling and exposure profiles (raw TCP, long-lived connections).

## Decision
- One **control-plane** binary (`services/controlplane`) with internal modules
  separated by Go packages and explicit interfaces: `iam`, `directory`,
  `authz`, `inventory`, `sessions`, `audit`, `secrets`, `license`, `api`.
  Modules communicate in-process; they do not share tables outside their
  module except through their package API.
- Each protocol gateway is a **separate binary and image**: `ssh-gateway`,
  `db-gateway`, later `graphical-gateway` and `k8s-gateway`.
- Background work (audit export, recording processing, directory sync) runs
  as roles of the control-plane binary selected by flag (`--role=api,worker`)
  so it can be scaled separately without a new code base.
- A module is extracted into its own service only with a new ADR showing a
  scaling, isolation or release-cadence need.

## Alternatives considered
- Microservices per domain: higher operational cost, distributed transactions
  for audit consistency, harder air-gapped installs.
- Single binary including gateways: a crash or CVE in a protocol parser would
  take down the API; cannot place gateways in a DMZ separately.

## Consequences
Simple deployment (few images). Module boundaries must be enforced by code
review and by a Go import-boundary lint (P1). Gateways need a stable internal
contract with the control plane ([ADR-0005](0005-gateway-authorization.md)).
