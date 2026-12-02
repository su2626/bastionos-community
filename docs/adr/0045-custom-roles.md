# ADR-0045: Custom roles

- Status: Accepted (the product owner chose "both: predefined, then checkable", 2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0020](0020-administrative-rbac.md) (administrative RBAC),
  [ADR-0044](0044-roles-by-function.md) (roles by function)

## Context

The product owner wants to give each person only the pages and functions
their job needs. ADR-0044 added three roles by function. The second half of
the choice is a role an organization defines itself by ticking rights,
for jobs the built-in roles do not fit (for example: watch live sessions
and read the audit log, nothing else).

## Decision

- **A custom role belongs to one organization**: a name (unique per
  organization regardless of case), a description, and a set of
  permissions. It is bound to a member or a group exactly like a built-in
  role (`role_bindings.custom_role_id`, migration `custom_roles`), and the
  permissions of every role held add up.
- **Only organization permissions can be chosen, and not all of them.**
  Installation permissions never; `roles:write` never (it gives oneself
  `org_admin`); nor `directories:write` and `identity_providers:write`,
  because a directory or a single sign-on provider decides who an account
  is and could vouch for any account. These stay with `org_admin`. The
  list is in code (`authz.AssignablePermissions`) and served to the
  console. In the system organization a custom role is still an
  organization role: it never reaches the installation.
- **What is stored is filtered again when permissions are evaluated.** A
  permission the code no longer allows grants nothing, even if a row still
  names it.
- **A right to change brings its read** (`assets:write` brings
  `assets:read`, `sessions:monitor` brings `sessions:read`). The server
  adds them; the console ticks and unticks them together.
- **Defined with `roles:write`, read with `roles:read`.** Since no custom
  role holds `roles:write`, a custom role never defines or gives a role.
  A group that holds a custom role is guarded like any group that holds a
  role (ADR-0044): changing its members or status needs `roles:write`.
- **`members:write` does not reach a member who holds a role.** Setting
  the password of, or removing, a member who holds any role (built-in or
  custom, directly or through a group) also needs `roles:write`. Without
  this, a custom role with `members:write` could reset an administrator's
  password, sign in and enrol its own second factor.
- **Changes apply at once** to everyone who holds the role. A role still
  bound cannot be deleted (`409 ROLE_IN_USE`): take it away first, so that
  nobody loses rights by surprise. An organization defines at most 200.
- **The console opens to any administrative right.** Until now the console
  opened to whoever read the inventory, which every built-in role does. A
  custom role may hold only the audit log or the groups: the console now
  opens to any right beyond `organization:read`, the dashboard and the
  inventory pages show with `assets:read` only, and `/admin` leads to the
  first page the caller may open.
- **The second factor** asked of administrators (ADR-0022) counts custom
  roles too.

## Consequences

- The *Rôles* page (Console › Identités) lists the built-in roles with what
  each grants, read only, and the custom ones. A custom role can start from
  any role; the rights a custom role may not hold are left out and the
  form says how many.
- Role pickers (new user, user and group panels, Organizations page) offer
  the custom roles of the organization after the built-in ones.
- The external accounts announced for P2 will hold no role at all, custom
  ones included: the rule is to be checked where bindings are created,
  which covers both kinds.
