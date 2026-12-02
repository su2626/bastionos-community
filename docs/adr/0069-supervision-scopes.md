# ADR-0069: Supervision scopes

- Status: Accepted (asked by the product owner, 2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0044](0044-roles-by-function.md) (roles by function),
  [ADR-0045](0045-custom-roles.md) (custom roles),
  [ADR-0036](0036-live-monitoring.md) (live monitoring)

## Context

The supervisor role (ADR-0044) read, watched and ended every session of
its organization, and listed every command. The product owner wants a
supervisor attached to teams (groups) or to users, seeing only what those
people do; and supervisors of supervisors, who see what the supervisors
below them do and everything those supervisors see.

## Decision

- **Permissions say what, the scope says whose.** The session permissions
  (`sessions:read`, `sessions:monitor`, `sessions:terminate`,
  `recordings:read`) are unchanged. A new scope narrows whose sessions
  they apply to.
- **Who sees the whole organization**: `org_admin` and `org_auditor`
  (direct or through an active group), and the installation's
  administrators and auditors. Their job is the whole organization.
- **Everyone else is scoped**: a holder of `org_supervisor`, or of a
  custom role with a session permission, sees their own sessions and
  those of the members their supervision links reach. With no link they
  see nobody else: the scope fails closed.
- **A supervision link** (`supervision_links`, migration 0057) makes a
  supervisor oversee a target. The supervisor is a member, or a group
  (each of its members supervises). The target is a member, a group (each
  of its members), or the whole organization (for a custom role that must
  see everyone without being an auditor).
- **Links chain.** Who oversees a member also oversees everyone that
  member oversees, at any depth, whether the member was reached directly
  or through a group. Cycles are harmless (the closure is a set). Links
  are followed whatever role the intermediate holds: the hierarchy is
  what was declared, not what each person can do today.
- **Groups count while active**, as for roles: a disabled group neither
  supervises nor is overseen.
- **A link gives no permission.** It only narrows or widens whose
  sessions a permission applies to.
- **Managed with `roles:write`, read with `roles:read`** (or the
  installation equivalents): a link decides what someone sees, like a
  role. No custom role holds `roles:write`, so a supervisor never widens
  their own scope. Creation and removal are audited (`admin.change`,
  resource `supervision_link`).
- **Enforced on the server, everywhere a session is reached**: the
  connection list and its activity counts, one connection, its commands,
  transfers, recordings and replay, its invitations (read and revoke),
  ending it, the live view (the ticket, and again at each heartbeat of
  the gateway: a link removed ends an open view), the command history and
  its export, and ad hoc runs. A connection outside the scope answers
  `404`, like one that does not exist.
- **The scope is of the connection's user.** A command typed by an
  invitee in a shared session belongs to the session of who opened it.
- **Any member reads their own scope** (`GET …/supervision-scope`), so
  the console can say what a list is narrowed to; reading another
  member's needs `roles:read`.

## Consequences

- **Behaviour change on upgrade**: existing supervisors, and custom roles
  with a session permission, see only their own sessions until links are
  created. Nothing is migrated: giving every existing supervisor the
  whole organization would keep the exposure the product owner asked to
  remove.
- The audit log (`audit:read`) is not scoped: it is the organization's,
  and a role that holds it reads all of it.
- *Console › Identités › Supervision* lists the links, filtered and paged
  on the server, attaches a member, a group or the organization to a
  supervisor through server-side search fields, and shows everything a
  member sees. The session and command pages tell a scoped caller how
  many people their lists cover.
- `GET …/members` takes `q`, so that member pickers search on the server.
- An organization holds at most 20,000 links; overseeing groups keeps the
  number small.
- The scope is computed per request by a recursive query over the links
  and the group memberships of the organization. It is not cached: a
  change applies at once.
