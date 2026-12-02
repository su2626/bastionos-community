# ADR-0054: Signed audit checkpoints and offline verification

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0011](0011-audit-pipeline.md) (tamper evidence),
  [ADR-0021](0021-audit-event-store.md) (per organization hash chain),
  [ADR-0050](0050-audit-export.md) (export)

## Context

Each organization's audit events form a hash chain (ADR-0021). It detects
an edit, a deletion or a reordering made without rewriting every later
hash, but someone with write access to the database can rewrite a whole
chain, or drop its last events. P2 asks for a tamper-evident chain:
EP-AUD-04, checkpoints signed with an OpenBao Transit key and a
verification tool.

## Decision

- **What is signed.** At a regular interval (`BASTION_AUDIT_CHECKPOINT_EVERY`,
  1 minute by default, 10 s to 1 h), the control plane signs, for each
  organization with new events, the sequence number and hash of its latest
  event, with the time of signing:

  ```
  bastionos.audit.checkpoint/v1
  org: <organization ID>
  seq: <sequence number>
  hash: sha256:<hex>
  signed_at: <RFC 3339, UTC, microseconds>
  ```

  The key is the Ed25519 Transit key `audit-checkpoints`, created on first
  use; its private part never leaves OpenBao. Checkpoints are stored in
  `audit_checkpoints` (migration 0047), append-only for the application.
- **Anchor outside the database.** After each checkpoint, the
  organization's latest signed event (sequence number and hash) is written
  to OpenBao KV (`orgs/<system organization>/audit-anchors/<organization>`),
  where a database writer cannot reach. Before it signs again, the signer
  checks that the chain still holds that event with that hash. A chain that
  was rolled back or rewritten is not signed: the signer logs it, and
  verification reports it as `broken`. Otherwise the signer would sign the
  shortened head again once checkpoints and events were removed together.
- **Heartbeat.** An organization without new events has its head signed
  again every hour. A recent checkpoint shows that signing goes on.
- **Replicas.** Each replica signs; two may sign the same head at once.
  Both checkpoints are valid, and nothing needs a lease.
- **Verification.** The whole chain is walked (ADR-0021), then every
  checkpoint is checked:
  - its signature verifies with the public key of its version;
  - the event it names exists;
  - that event has the hash it signs.
- **Results.**
  - `broken`: an event was rewritten, even with consistent hashes; the chain
    was truncated after a checkpoint; or a checkpoint is forged.
  - `broken` also when the chain no longer holds its anchor.
  - `stale`: events stay unsigned for more than three intervals, or the
    latest checkpoint is older than the heartbeat plus three intervals.
    Either signing stopped, or recent checkpoints were removed together with
    their events.
  - `unsigned`: there is no OpenBao, so nothing is signed and only the chain
    itself is verified.
  - `ok`: none of these.
- **Where.**
  - In the console, on request (« Vérifier l'intégrité » on the Audit page),
    through `GET /orgs/{orgId}/audit-integrity` (`audit:read` or
    `installation:audit:read`).
  - Offline, with `controlplane audit verify --keys FILE [--org SLUG]`. It
    needs only the database and public keys downloaded beforehand
    (`GET /audit-checkpoint-keys`, or the console link), so its answer does
    not rest on the installation's OpenBao. Exit status 3 when an
    organization is broken or stale.

## Consequences

- A rewrite of a chain is detected as long as the key stays in OpenBao.
  Detection holds as long as the public keys used for verification were
  kept outside the installation.
- **Limit: the most recent events.** Events after the latest checkpoint
  (at most one interval) are not anchored yet. With OpenBao, a rollback
  past the anchor is `broken` in the console at once, and is never signed.
  The offline command has no anchor, since it reads only the database.
  There, events dropped together with their checkpoints show only as
  `stale`, after the heartbeat plus three intervals. The audit export
  (ADR-0050) is the copy outside for that window.
- Verification reads the whole chain: it is run on request, not on every
  page.
- One checkpoint per active organization per interval, plus one per hour
  each: about 10,000 rows a day for 400 organizations.
- Retention (EP-AUD-05) must keep a checkpoint as the anchor of the first
  event kept, and verification must then start from it.
- Not done here:
  - a checkpoint also sent to the export destinations;
  - an alert when the result becomes `stale`;
  - verification of an exported copy.
