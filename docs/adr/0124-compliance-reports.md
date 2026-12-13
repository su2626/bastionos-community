# ADR-0124: What a monthly compliance report reads from the core

- Status: Accepted (2026-12-12)
- Date: 2026-12-12
- Builds on: [ADR-0075](0075-premium-modules-and-module-grants.md)
  (premium modules), [ADR-0079](0079-module-recertification-and-evidence.md)
  (recertification and evidence through the module API); premium
  ADR-0011 (the monthly compliance report)

## Context

Compliance Center (premium) makes an evidence pack: counts and the list
of members, as JSON, for an auditor. Security officers ask each month
for something they can read and forward:

- who can access what: each member, each account they can open, and how;
- the access that is no longer used and should be removed;
- the sessions opened outside working hours.

The module API gave none of it: it listed the entitlements a member
holds directly (roles, groups, policy subjects), not the accounts those
grant, and not the connections.

## Decision

1. **Who can access what.** `GET /module/v1/orgs/{org}/evidence/access`
   lists members by ID, at most 100 per page (`after`, `limit`), each with
   the accounts they can open: account, asset, address, platform,
   privileged, protocols, actions, the allow policies that grant it (ID
   and name), and the member's last connection on the account.
   - It is `access.Reachable`, not `Evaluate`: validity dates hold, but
     an allow narrowed by a source network or a schedule counts, and marks
     the access `conditional`; a deny takes actions away only when it has
     no such condition (one that has marks the access `conditional`). A
     report lists what could be opened at some hour from some address; a
     gateway still decides with `Evaluate` at each connection.
   - Active accounts of active assets only, and the first
     `MaxAccessRows` (20,000) account and protocol pairs by asset name, as
     the workspace does; beyond, `truncated` says so.
2. **Connections of a period.** `GET .../evidence/connections?from=&to=`
   lists the connections started in `[from, to)` (at most 400 days), by
   start then ID, at most 1,000 per page (`after` is
   `<RFC 3339 time>/<id>`): member, account, privileged, asset, protocol,
   client address, start, end, whether it was recorded, and the names of
   the policies that allowed it. Nothing of what was typed or seen.
3. Both are read-only, on the `evidence` route (Compliance Center only),
   and answer `MODULE_NOT_ENTITLED` once the license no longer entitles
   the module, like the evidence pack.
4. **Console operations**, forwarded to the module like its packs:
   `/orgs/{org}/compliance-reports` (list, make one for a month, read,
   download the PDF with `X-Content-SHA256`) and
   `/orgs/{org}/compliance-report-settings` (read, set, remove). Making a
   report and changing the settings need the module entitled and
   `compliance:manage`; reading and downloading need `compliance:read`;
   removing the settings stays open after expiry. The console shows them
   in a "Monthly reports" tab of Compliance.

## Consequences

- No migration and no new permission: the core reads what it already
  keeps (policies, memberships, connections). `connections_recent` serves
  the period, `connections_user` the last use.
- A member reaches the report's "who can access what" only through
  `compliance:read`, as the evidence pack: the report is as confidential
  as the access it describes.
- `Reachable` over-reports on purpose. An access shown "conditional" may
  never have been possible from where the member works; the report says
  so rather than hide it.
