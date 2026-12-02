# ADR-0087: Activity and accounts for Security Intelligence

- Status: Accepted (2026-11-21)
- Date: 2026-11-21
- Builds on: [ADR-0075](0075-premium-modules-and-module-grants.md) (premium
  modules and the module API), [ADR-0021](0021-audit-event-store.md) (the audit
  chain), [ADR-0080](0080-module-operations-state.md),
  [ADR-0012](0012-premium-boundary.md); premium
  [ADR-0008](https://github.com/su2626/bastionos-premium/blob/main/docs/adr/0008-security-intelligence.md)

## Context

Security Intelligence (premium, P5) tells a security team when sign-ins,
access decisions or accounts look wrong: someone guessing passwords, a
member on a new network or at an unusual hour, a burst of refusals, a
member reaching many accounts or a privileged one for the first time,
secrets never changed and accounts nobody uses. The audit, its export to a
SIEM and the sign-in limits stay in the core, never limited (ADR-0012).

The module has its own database (ADR-0075). What it needs is already in
the core: every sign-in is an event of the system organization's audit
chain, every access decision an event of its organization's, and each
account's facts are in the inventory. At 400 organizations, it must read
them as a stream, from where it stopped, without the core keeping a cursor
for it.

## Decision

1. **Routes.** Three read-only module routes, for `module/security-intelligence`
   only, each needing the module entitled (`403 MODULE_NOT_ENTITLED`
   otherwise):
   - `GET /module/v1/orgs/{system}/security/organizations`: the
     organizations, by ID (system organization only, `404` otherwise).
   - `GET /module/v1/orgs/{org}/security/activity?after=&limit=`: the
     organization's chain after the sequence number `after`, at most `limit`
     events (1,000) looked at, in order. Sign-ins
     (`auth.login.succeeded`, `auth.login.failed`) and access decisions
     (`access.decision`) are projected: time, kind, outcome, the member's
     ID and name, source address, account, protocol and reason code; the
     account's name, asset and `privileged` as they are now. A sign-in
     still waiting for its second factor is not one: the event that
     completes it is. Other events are looked at and left out. `next` is
     the last sequence number looked at, `more` whether events are left.
   - `GET /module/v1/orgs/{org}/security/accounts?after=&limit=`: the
     accounts by ID (1,000 a page): name, asset, credential type,
     `privileged`, status, whether a secret is held and when it changed,
     creation, and the last use (the last connection started with it).
     Never a secret or its reference.
2. **Index.** Migration 0070 adds `connections_account (org_id, account_id,
   started_at DESC)` for the last use, read once a day per account.
3. **Audit.** The module records its findings' changes in the organization
   with the shared audit route
   (`bastionos.audit.security_intelligence.finding.updated/v1`), searched
   in the `access` category.
4. **Permissions.** `security:read` and `security:manage` per organization,
   assignable to custom roles, `manage` implying `read`. The administrator
   has both, the auditor and the supervisor read, the responder (ADR-0046)
   has both: it is who acts on what the module finds.
5. **Console.** `GET /orgs/{orgId}/security/summary`, `GET .../findings`
   (status, severity and rule filters, server pages), `GET
   .../findings/{id}` and `POST .../findings/{id}/status` are forwarded to
   the module with the caller's security permissions. None needs the
   module entitled now: after the license, findings stay readable and can
   be closed. The console's Detections page sits in the Audit space and
   shows only when the installation reaches the module.

## Consequences

- The module reads the audit chain as it is stored: what the retention
  purge (ADR-0063) removed is not read, which only matters when the module
  is installed long after the core.
- Names are those of now, not of the event: a renamed account shows its
  new name, which is what a security officer looks up.
- Reading 1,000 events of an organization is one indexed range of its
  chain. A busy organization is read in several pages a minute (the
  module reads at most 20,000 events per organization and minute).
- The module learns member names, addresses and account names, never a
  secret, a command or a recording.
