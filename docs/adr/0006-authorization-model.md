# ADR-0006: Authorization model: RBAC with ABAC conditions

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
Requirements: RBAC and ABAC; permissions per asset, group and account; time
and network restrictions; time-bound grants; group mapping from
LDAP/AD/OIDC/SAML ([IAM-SSO-AD-SYNC](../features/IAM-SSO-AD-SYNC.md)); a
least-privilege default on conflicts.

## Decision
- **Administrative RBAC**: roles are sets of permissions on API resources
  (`assets:read`, `sessions:monitor`, `sessions:terminate`, `audit:replay`…),
  scoped to an organization.
- **Access policies** grant subjects (users, groups) actions on targets
  (assets, asset groups/nodes, accounts, protocols) with **conditions**:
  validity window (start/end, i.e. time-bound JIT), weekly schedule and time
  zone, source CIDR, MFA freshness, client type. Explicit **deny** policies
  take precedence over allows.
- Evaluation is in-process in the control plane, deterministic, and returns
  the matched policy IDs for audit. A **simulation** endpoint evaluates a
  hypothetical request without connecting.
- Directory-sourced memberships are stored separately from local
  assignments; the effective set is their union, and deny wins.
- Policies are typed records in PostgreSQL, not a free-form policy language,
  in the first releases. Adopting Cedar (`cedar-go`, Apache-2.0) or OPA as
  the evaluator is reconsidered in P2 if conditions outgrow the typed model.

## Alternatives considered
- OPA/Rego from day one: powerful but hard for administrators to reason about
  and to explain in the UI; extra dependency.
- Cedar from day one: good fit, but the Go implementation is younger;
  re-evaluate when needed.

## Consequences
The typed model is easy to explain in the UI and to compute for seat counting
(effective permission to open a session). A property-based test suite checks
that deny always wins and that no condition widens access.
