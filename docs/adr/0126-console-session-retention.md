# ADR-0126: Retention of console sessions

- Status: Accepted (2026-12-14)
- Date: 2026-12-14
- Builds on: [ADR-0019](0019-local-authentication-and-sessions.md) (sessions),
  [ADR-0063](0063-audit-retention.md) (audit retention)

## Context

A console session is a row of `sessions` (migration 0003). When it ends,
by sign-out, revocation, its lifetime or its idle limit, the row stays:
migration 0003 keeps it "for the audit trail until a retention job removes
them". No job did, so the table grew with every sign-in for the life of
the installation. Other short-lived rows are already cleaned up as they
go: terminal tickets and database tokens when new ones are made, single
sign-on logins when a new one starts.

## Decision

1. **The audit retention job removes them.** `controlplane audit purge`
   (the Helm CronJob and the Compose `audit-retention` service, once a
   day) also deletes the console sessions that ended before the same cut,
   400 days by default: sessions are the trail of sign-ins and follow the
   events that describe them. No new setting, no new service. With
   retention off, every session is kept, as every event is.
2. **Ended means** revoked, past its lifetime or past its idle limit
   before the cut. A live session is never touched.
3. **A session a record names is kept.** Terminal tickets, ad hoc runs,
   live views (`connection_monitors`) and share joins name the session
   that made them, as history. Those sessions stay until the records
   that name them go; the job counts them (`kept`). Their WebAuthn
   challenge goes with the session (`ON DELETE CASCADE`).
4. **The schema owner deletes.** The job runs with the migration login,
   as for audit events; the application role still deletes no session.
   The tenant tables that name sessions are read one organization at a
   time, under row-level security, in the purge's transaction.
5. **Installation-wide.** Sessions belong to users, who belong to the
   installation: a purge limited to one organization (`--org`) leaves
   them. A dry run (no `--apply`) only counts.
6. **Reported on the log**, one line per run: `console sessions purge`
   with `due`, `kept` and `purged`. The JSON output of the command is
   unchanged. A failure there makes a one-off run exit 1; a scheduled run
   tries again the next day.

No migration: the owner needs no grant.

## Consequences

- An installation upgraded with sessions older than its audit retention
  loses them at the first run, as it loses those events.
- Who signed in when, beyond the retention, is no longer in the database;
  the audit events of sign-ins are gone at the same time anyway, and an
  export destination keeps both for as long as it is told to.
