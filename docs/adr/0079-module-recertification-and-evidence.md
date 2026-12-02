# ADR-0079: Access recertification and evidence through the module API

- Status: Accepted (2026-11-21)
- Date: 2026-11-21
- Builds on: [ADR-0075](0075-premium-modules-and-module-grants.md) (premium
  modules and the module API), [ADR-0054](0054-signed-audit-checkpoints.md)
  (signed audit chain), [ADR-0044](0044-roles-by-function.md) (roles by
  function), [ADR-0012](0012-premium-boundary.md)

## Context

P4's Compliance Center (premium) answers two questions auditors ask every
ISO 27001, SOC 2 or NIS2 cycle. First, does someone check, regularly, that
each person still needs the access they hold, and is what they no longer
need taken away? That is an access recertification. Second, what did the
access controls look like on a given date: who could sign in, who
administered, who used a second factor, which grants had no end? That is an
evidence pack. With 400 members, 400 groups and 400 policies, neither can
be gathered by hand from screenshots.

The module has its own database (ADR-0075) and never reads or writes the
core's. It needs three things from the core:

- the list of what to review;
- a way to revoke what was not kept;
- the facts a pack records.

The core must also keep deciding who is allowed to do what.

## Decision

1. **What is reviewed.** `POST /module/v1/orgs/{org}/entitlements` lists,
   one kind at a time, the access a member holds directly:
   - `role`: a role binding to the member, built-in or custom. The target
     is the binding.
   - `group`: a membership, with how the member came in (`manual`,
     `directory`, `sso`).
   - `policy`: being named by an allow policy that no module manages.
     Grants made by Access Workflow end on their own and are not reviewed.

   Access that comes through a group is reviewed as the group membership.
   The list can be narrowed to some groups or policies. It comes in pages
   of up to 500, ordered by member, target and source, with an opaque
   cursor, so that a campaign over 20,000 entitlements is a few dozen
   calls. Each entitlement carries the member's name and status, so that a
   reviewer sees who they decide about.
2. **Revoking.** `POST .../entitlements/revoke` takes an entitlement away
   because its reviewer did not keep it, or because the campaign ended
   undecided and its owner chose revocation. The core checks again at each
   call, never trusting the module:
   - the license still entitles the module;
   - the campaign's owner is still a member holding `compliance:manage`
     and the right to change what is revoked (`roles:write`,
     `groups:write` or `policies:write`);
   - the reviewer is still a member.

   The change is the core's usual one (unbind, remove a group member,
   remove a policy subject), audited with the reviewer as actor. An
   entitlement already gone answers `absent`. A membership that came from a
   directory or an identity provider answers `manual` and is left as it
   is, because the next sync would bring it back: it must be removed at
   its source. The last direct administrator of the system organization
   stays (`LAST_ADMIN`). A freeze does not stop revocation, since it only
   takes access away, as revoking a grant does (ADR-0075). Revoking needs
   no right of the reviewer: a campaign names its reviewers, as a workflow
   names its approvers. The module keeps a member from deciding about
   their own access.
3. **Evidence.** `GET .../evidence` returns the facts of one instant:
   - members (active, external, with a second factor, through SSO,
     without one);
   - administrators and those without a second factor;
   - role counts;
   - groups and synced memberships;
   - policies (active, deny, running temporary grants, allow policies
     without an end, direct members);
   - assets and accounts (privileged, with a stored secret, rotated in 90
     days);
   - connections and recorded connections in 30 days;
   - the last signed audit checkpoint and checkpoints in 30 days;
   - freezes in 90 days and command reviews in 30 days.

   `GET .../evidence/members` lists the members a page at a time: source,
   second factor, direct roles, group count, last connection. It reads no
   secret and no recording.
4. **Who, and while entitled.** Only `module/compliance-center` uses these
   routes, and only while the license entitles it. Once the license ends,
   the module keeps what it gathered, read-only, and gathers nothing new. The module
   also reads members (`/users`) and records its own events (`/audit`),
   which are searched with the `access` category
   (`bastionos.audit.compliance_center.*`).
5. **Permissions.** Two permissions are added, which custom roles may
   hold:
   - `compliance:read` reads packs and campaigns;
   - `compliance:manage` launches them, and implies `compliance:read`.

   `org_admin` and `org_access_manager` hold both; `org_auditor` holds
   `compliance:read`. No migration is needed, since permissions are not
   stored in the database.

## Consequences

- An evidence pack's integrity rests on the signed audit chain: the module
  records each pack's digest there (premium ADR-0005), so a pack altered
  later no longer matches its event.
- Removing a policy subject audits `access_policy` `remove_user`, a new
  action. A policy left without subjects grants nothing and is kept, so
  that its history stays readable.
- Revocations follow the core's rules for each change, so they cannot do
  more than an administrator could by hand.
