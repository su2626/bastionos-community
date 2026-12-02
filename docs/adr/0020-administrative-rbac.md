# ADR-0020: Administrative RBAC with built-in roles

- Status: Accepted
- Date: 2026-11-17
- Deciders: lead architect

## Context

[ADR-0006](0006-authorization-model.md) separates administrative RBAC
(who may manage BastionOS) from access policies (who may open a session
to an asset, EP-AUTHZ-02). EP-AUTHZ-01 needs the first one before any
management endpoint can be opened. Users are global and belong to
organizations ([ADR-0004](0004-tenancy-model.md)); the system organization
holds installation-wide administrators.

## Decision

- **Built-in roles, defined in code.** `org_admin` (every organization
  permission) and `org_auditor` (read only). Roles map to permissions
  such as `members:write` or `roles:read` in package `authz`; the database
  only stores role names (CHECK constraint), so a release can extend a
  role without a data migration. Custom roles are deferred until a
  customer needs them.
- **Implicit member permission.** Every member of an active organization
  holds `organization:read` there.
- **Bindings per organization.** `role_bindings` grants a role to a member
  or to a group of the organization (composite foreign keys keep subjects
  inside it; removing a member removes their bindings). A group binding
  applies only while the group is active, whatever the membership source.
- **Installation scope through the system organization.** A role bound in
  the system organization also grants `installation:*` permissions:
  `org_admin` manages every organization and user, `org_auditor` reads
  them. Installation permissions never come from any other organization.
- **Fail closed.** A disabled user, a non-member, or anyone in a disabled
  organization holds no organization permission.
- **No lockout by API.** The last `org_admin` bound directly to an active
  user of the system organization cannot be unbound, removed from the
  system organization or disabled (`409 LAST_ADMIN`); these changes take
  one advisory lock so concurrent ones cannot both pass. Nobody disables
  their own account (`409 SELF_DISABLE`). An installation with no
  administrator yet is not blocked.
  `controlplane admin set-password` binds `org_admin` to the account it
  creates or recovers.
- **No existence leak.** A resource in an organization the caller cannot
  see answers `404`; `403` only when it is visible but the action is not
  allowed.
- **Evaluation per request**, in the control plane, from PostgreSQL. No
  cache yet; one query per organization involved.

## Alternatives considered

- **Custom roles from the start**: more UI and validation work, and harder
  to reason about for the first customers.
- **Permissions stored in the database**: an upgrade adding a permission
  would need a migration of every role.
- **A separate installation-admin flag on users**: a second mechanism next
  to roles; the system organization already exists for this (ADR-0004).

## Consequences

- Positive: simple to explain and to test (property: no permission from
  another organization; auditors never write).
- Negative: two fixed roles only; finer delegation (e.g. "user manager")
  needs a later change.
- Follow-up: audit events for bindings once the audit pipeline exists;
  access policies (EP-AUTHZ-02) reuse the subject model (users, groups).
