# ADR-0075: Premium modules on the internal listener, and access granted by a module

- Status: Accepted (2026-11-21)
- Date: 2026-11-21
- Builds on: [ADR-0012](0012-premium-boundary.md) (Community / Premium
  boundary), [ADR-0005](0005-gateway-authorization.md) (internal mTLS
  listener), [ADR-0013](0013-licensing.md) (license entitlements),
  [ADR-0024](0024-policy-actions.md) (policy actions)

## Context

P4 brings the first premium module, Access Workflow (self-service access
requests and approval chains, `bastionos-premium/modules/access-workflow`).
ADR-0012 placed modules in services of their own, reaching the core only
through stable interfaces, and required that a module's absence or expiry
never block access. Nothing in the core lets a module in yet: the internal
listener accepts gateways only, the console has no way to reach a module,
and an approved request has nothing to turn into.

## Decision

1. **A module is a peer of the internal listener.** Its certificate from
   the internal CA names `spiffe://<domain>/module/<id>`, with `<id>` one of
   the module IDs of the premium manifests (`access-workflow`,
   `secrets-autopilot`, `infrastructure-discovery`, `compliance-center`,
   `operations-ha`, `security-intelligence`). The control plane reaches it
   at `BASTION_MODULE_URLS` (`access-workflow=https://access-workflow:8443`,
   comma-separated) over mTLS, and accepts only a server whose identity is
   exactly that module's. No shared secret, no API token.
2. **The console reaches a module through the core API.** Each module
   operation is an operation of the core's OpenAPI contract
   (`/orgs/{orgId}/access-requests`, `/orgs/{orgId}/approval-workflows`...),
   validated, authenticated and frozen by panic mode like any other. The
   control plane forwards it to the module's `/module/v1/...` with the
   caller in headers: `X-Bastion-Org`, `X-Bastion-User`,
   `X-Bastion-User-Name` and `X-Bastion-Permissions` (the caller's
   permissions among those the module reads). A module trusts these headers
   only on a connection whose peer is the control plane. The module's
   answer is returned as it is when it is JSON of the expected status, and
   as `MODULE_UNAVAILABLE` (503) otherwise, unreachable modules included.
3. **Entitlement is the core's.** A module's operations that change
   something are refused with `MODULE_NOT_ENTITLED` (403) unless the license
   entitles the module now (`licensing.State.Entitled`). Reading stays open
   after expiry (the manifests' `read-only`), and so do the operations that
   end access early (cancel, revoke): an expired license must never keep
   access open. `GET /orgs/{orgId}/modules` tells any member which modules
   are entitled and configured, for the console's menus.
4. **What a module may ask of the core** is a small API on the internal
   listener, `/module/v1/orgs/{org}/...`, each route for the modules that
   need it (Access Workflow for all of those below):
   - `grants`: create, list and delete **module grants**;
   - `users/{id}`: an organization member's status and groups, to decide
     who may approve;
   - `accounts/{id}`: an account, its asset and the asset's nodes, with
     every ancestor, to match approval rules;
   - `catalog`: active accounts in a scope (nodes, assets, accounts) by
     name, so that a requester finds what may be requested without reading
     the inventory;
   - `audit`: one event in the organization's audit chain, schema
     `bastionos.audit.<module>.<event>/v1`, with the module named in the
     data. The chain, its checkpoints and its export are the core's.
   A module cannot read secrets, sessions, recordings or policies, and
   cannot change anything else.
5. **A module grant is an access policy** (migration 0063): an allow for one
   user on one account, for the actions asked, until a `valid_until` that
   is required and at most 31 days after its start. It carries `managed_by`
   (the module) and `reference` (the module's request). The decision, the
   connections, the console's targets and the audit treat it as any
   policy. It cannot be changed through the API (`POLICY_MANAGED`); an
   administrator can delete it, which revokes it: the connections it
   authorized end at their gateway's next heartbeat, and none outlives its
   `valid_until`. A module creates grants
   only while entitled; deleting one is always allowed. Ended module grants
   are purged a week after their end, with one audit event per purge.
6. **New permissions**: `access_requests:read` (every request of the
   organization) and `access_requests:configure` (the approval workflows),
   held by `org_admin` and `org_access_manager`; the auditor reads. Asking
   for access and approving need no permission: an approver is named by
   the workflow.

## Consequences

- The core exposes the operations of a module in its public contract,
  documented and validated, and a module evolves with the core's contract
  version. A module ships its own service, database and image.
- A module that is down or no longer entitled leaves every grant it made
  working until its end, and every other access untouched. Revocation and
  the expiry of grants never depend on the module.
- The core's internal CA must issue module certificates; the development
  secrets script makes Access Workflow's, and the module's own deployment
  files carry the rest.
- Not done: command approval by a module (`session.command-approval`),
  module events over NATS, modules registered at run time.
