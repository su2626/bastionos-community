# ADR-0021: Transactional, hash-chained audit event store

- Status: Accepted
- Date: 2026-11-17
- Deciders: lead architect

## Context

The [engineering rules](../ENGINEERING-RULES.md) require structured, versioned, tamper-evident audit events.
Logins, password changes, user status, organizations, memberships, groups
and role bindings were changing with only log lines, which are neither
durable nor tamper-evident. The envelope is specified in
[API-AND-EVENTS](../architecture/API-AND-EVENTS.md) §4. Export to NATS
JetStream and external sinks (EP-AUD-03) and signed checkpoints (EP-AUD-04)
come later, but no change may be lost meanwhile.

## Decision

- **Same transaction as the change.** Producers call `audit.Append(ctx, tx,
  event)` as the last statement of the transaction that makes the change.
  Either both commit or neither does; a failed audit write fails the
  change. Events with no change (refused logins) are written in their own
  transaction.
- **Store, not only outbox.** `audit_events` is the durable record
  in PostgreSQL. A later relay reads it in sequence order to publish to
  JetStream and exporters, tracking its position outside this table.
- **One hash chain per organization.** Each envelope carries
  `chain.seq` (gap-free per organization) and `chain.prev_hash`, the
  SHA-256 of the previous envelope. The stored `hash` is the SHA-256 of
  the exact envelope bytes, kept as `bytea` (jsonb would re-encode them).
  Appends to one chain are serialized by an advisory lock held until
  commit. `audit.Verify` recomputes the chain.
- **Installation-level events belong to the system organization**:
  logins and logouts, users, passwords, organizations.
- **Append-only for the application.** The runtime role is granted
  `SELECT` and `INSERT` only. The table is tenant-scoped (row-level
  security); the writer switches the transaction's organization scope for
  its insert and restores it.
- **Content.** Actor (from the request's session, or `system` for the
  break-glass command), target identifiers, outcome and a `data` object
  with reason codes, resource, action and the *names* of changed fields.
  Never passwords, tokens, CSRF tokens, hashes or field values that may be
  personal (e-mail). A refused login records the attempted username
  (truncated) and the client address. Rate-limited attempts are not
  recorded (they would let a client grow the table); they are logged.
- **Schemas.** `bastionos.audit.auth.login.succeeded/v1`,
  `…auth.login.failed/v1`, `…auth.logout/v1`, `…admin.change/v1`.

## Consequences

- The chain detects edits, deletions and reordering made through any path
  that does not also rewrite every later hash. Someone with write access
  to the database *can* rewrite a whole chain: EP-AUD-04 adds checkpoints
  signed with an OpenBao Transit key, so a rewrite becomes detectable from
  outside the database.
- Audited changes to one organization are serialized at commit time.
  Administrative changes and logins are rare enough; gateways' session
  events (high volume) will need per-session chains or batching, decided
  with EP-AUD-03. Batching chosen (2026-11-20): the command and statement
  reports of one organization that arrive together are recorded in one
  transaction, their events appended with one turn of the lock
  (`audit.AppendAll`). The chain is the same; each report still returns
  only once committed; a report refused on its own is rolled back to its
  savepoint, and a failed transaction fails every report in it.
- Retention (EP-AUD-05) must delete whole prefixes of a chain and keep the
  last deleted hash as the new anchor.
