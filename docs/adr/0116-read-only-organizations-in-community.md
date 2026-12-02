# ADR-0116: Organizations beyond the first are read-only in Community

- Status: Accepted (chosen by the product owner, 2026-11-30)
- Date: 2026-11-30
- Builds on: [ADR-0098](0098-community-core-and-enterprise-build.md),
  [ADR-0113](0113-organizations-made-by-the-enterprise-build.md)

## Context

ADR-0113 took the creation of organizations out of the core, but an
installation that already holds several organizations kept all of them
fully usable in Community: made under an Enterprise trial or license, then
run by Community images or with the license ended, it had several
organizations for free. The product owner's rule for an ended license
(2026-11-24) is that Enterprise functions stay readable, never usable, and
that data, audit, recordings and open sessions are never touched.

## Decision

1. **Which organization stays usable.** When multi-org is closed (a
   Community build, or a license that does not open `multi-org` now, past
   its grace), the system organization and the *first* active
   organization by creation stay fully usable. Every other active
   organization is read-only (`api.Server.OrgReadOnly`,
   `iam.Store.FirstOrganization`).
2. **Read-only configuration.** A change under `/orgs/{orgId}/…` is
   refused with `EDITION_REQUIRED` (`multi-org`, Standard): new assets,
   accounts, members, groups, policies and templates and their changes.
   Reads are unchanged, and a change that only disables something passes
   (as ADR-0098 §2).
3. **Access is never cut** (engineering rules: license expiry never disables core
   privileged access or security controls). Connecting with what exists
   stays possible, with its tickets and tokens, as do approving access,
   replacing and rotating the secrets of existing accounts, ending or
   refusing access (terminate, revoke, deny, freezes, removing members and
   role bindings, members' passwords), every LDAP and Active Directory
   operation (never gated by an edition) and the organization's own
   settings (`PATCH /orgs/{id}`). The list is `readOnlyOrgAllowed`.
4. **Choosing another.** Disabling the first organization makes the next
   one usable: one at a time, never several.
5. **Moving back.** A one-way move of a read-only organization's
   inventory into the usable one comes in 1.4.1 (asked by the product
   owner, 2026-11-30); its audit and recordings stay where they are.

## Consequences

- Nothing is deleted, hidden or cut: a Community installation that held
  several organizations reads them all, with their audit and recordings,
  and its users keep reaching what they reached. What it cannot do for
  free is grow them.
- An Enterprise license that opens `multi-org` again makes every
  organization usable at once.
- The core's service tests run as the Enterprise build for organizations
  by default (`multiOrg()`); `community()` returns to the Community build.
