# ADR-0127: Notice before an access ends

- Status: Accepted (2026-12-14)
- Date: 2026-12-14
- Builds on: [ADR-0024](0024-policy-actions.md) (policy actions),
  [ADR-0050](0050-audit-export.md) (audit export)

## Context

An access policy may end (`valid_until`): a contractor's access for a
month, a project's for a quarter. When it ends, the members it granted
find out at their next connection, refused, and the administrators find
out from them. Other bastions warn ahead: the members see the date, and
the administrators get a notice they can act on (extend, or let it end).

The core sends no e-mail. What it has is the audit chain, which export
destinations (SIEM, ADR-0050) and the Enterprise alerts read, and the
console, which every member opens.

## Decision

1. **Community.** It is part of access control, a core requirement.
2. **An audit event, once per end.** Every hour the control plane looks,
   in every active organization, for the active allow policies whose end
   is within 7 days and that were not announced for that end, and audits
   `bastionos.audit.access.policy_ending/v1` for each: actor `system`,
   target `access_policy_id`, data `name`, `valid_until`, `users` and
   `groups` (IDs, at most 100 of each). It records the end announced
   (`ending_notice_for`, migration 0094) in the same transaction. A policy
   whose end is moved is announced again when its new end draws near.
   Denies, disabled policies and the grants of premium modules
   (`managed_by`, hours long, with their own notifications) are not.
3. **The members see the date.** `my-access` gives, for each account,
   `ends_at`: the latest end of the allows that still grant it an action,
   absent when one of them never ends (`Decision.Ends`; `Decision.Until`,
   the earliest end, still bounds each connection). The workspace shows
   "Access until <date>" when it is less than a week away.
4. **Category `access`**: the event is found with the access events in
   the audit search and exported like them.

## Consequences

- Administrators who want a mail or a ticket build it on their SIEM or
  log platform from `access.policy_ending`; nothing is sent by the core.
- At the upgrade, policies already ending within a week are announced at
  the first pass.
- Users who are members through a group are named by the group's ID in
  the event; the workspace shows each of them the date.
