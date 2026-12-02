# ADR-0044: Roles by function, then custom roles

- Status: Accepted (the product owner chose "both: predefined, then checkable", 2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0006](0006-authorization-model.md) (authorization
  model), [ADR-0020](0020-administrative-rbac.md) (administrative RBAC)

## Context

Two built-in roles exist per organization: `org_admin` (everything) and
`org_auditor` (reads everything). The product owner asks to give a user
only the pages and functions their job needs: someone who manages servers
has no reason to read the audit log, someone who watches sessions has no
reason to change access policies. A member without a role already
administers nothing and sees only the workspace; what they may connect
to, and with which protocol and file actions, is decided by access
policies (ADR-0006), not by roles.

## Decision

- **Three built-in roles by function** join the two existing ones. Their
  permissions stay in code (package `authz`); the database only constrains
  the names (migration `roles_by_function`).

  | Role | Manages | Also reads |
  | --- | --- | --- |
  | `org_operator` | assets, nodes, zones, site connectors, accounts, account secrets | — |
  | `org_access_manager` | groups, access and command policies | members, assets, accounts |
  | `org_supervisor` | sessions (see, watch live, end), recordings | members, assets |

- **Roles add up.** A user or a group may hold several; the permissions
  are the union. The console's menu already follows permissions, so each
  role sees its own pages only.
- **No role by function reaches the installation**, even bound in the
  system organization. None may give a role: only `org_admin` holds
  `roles:write`.
- **A group that holds a role is not managed with `groups:write` alone.**
  Its members receive the role, so adding or removing a member, disabling
  or re-enabling it also needs `roles:write` (`403` otherwise). Without
  this, an access manager could join the administrators' group. Renaming
  it stays open, and directory synchronization is not concerned.
- **Custom roles come next**, in their own change: an organization defines
  a role by ticking permissions. The built-in roles stay as ready-made
  starting points.
- **Workspace functions stay with access policies**: SSH without file
  transfer is an allow with the `connect` action only; databases are the
  policy's protocols. Ad hoc commands and session sharing are open to
  whoever may connect today; making them policy actions is a separate
  change.

## Consequences

- An upgrade adds three role names; existing bindings are unchanged.
- The audit log stays with `org_admin` and `org_auditor`.
- A supervisor reads commands and recordings of every session of the
  organization: the role is to be given with that in mind.
