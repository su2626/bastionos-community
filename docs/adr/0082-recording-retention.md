# ADR-0082: Retention of session recordings

- Status: Accepted
- Date: 2026-11-21
- Builds on: [ADR-0023](0023-session-recordings.md) (session recordings),
  [ADR-0063](0063-audit-retention.md) (audit retention)

## Context

Session recordings hold personal data and, on screen, secrets (risk R-10).
They were kept for ever: the recordings table only grows, the application
role may only read and insert it, and nothing deleted the objects in the
bucket. The audit already has a retention (ADR-0063); recordings, which
are much larger and more sensitive, had none. Deleting a recording cannot
be undone, and some customers must keep recordings for years.

## Decision

- `controlplane recordings purge --older-than DAYSd|off [--org SLUG]
  [--apply] [--repeat 24h]` purges the recordings that **ended** before
  the cut-off, organization by organization. Without `--apply` it only
  reports what is due (count and bytes), as JSON.
- A purge deletes the **object** from the bucket first, outside any
  transaction, then marks the row `purged` with `purged_at` (migration
  0067), in batches of 200. The row is kept: the connection still shows
  that a recording existed and when it was purged. A crash between the two
  steps leaves a `stored` row whose object is gone; the next run deletes
  again (deleting nothing succeeds) and marks it. `failed` rows have no
  object and are only marked.
- An object under Object Lock (a retention not ended, or a legal hold) is
  not deleted: the purge reads its lock first, because S3 accepts a delete
  marker in front of a locked object and the recording would look gone
  while the bucket keeps it. Such a recording, or one the bucket refuses to
  delete (missing rights), stays `stored`; the run goes on with the others,
  reports `refused` with the error, exits with code 3, and the next run
  tries again. BastionOS never works around a lock the customer set.
- Each batch is audited (`bastionos.audit.admin.recording_retention.purged/v1`,
  system actor "recording retention") with the count, the bytes and the
  cut-off. Replaying a purged recording answers 409 `RECORDING_UNAVAILABLE`;
  the console shows it as *purged*, with the date.
- The purge needs the login that owns the schema (the migration user) and
  the recordings' object storage, not OpenBao: a deleted object is never
  decrypted. The application role still cannot change recordings.
- **Off by default.** Compose runs the service `recording-retention` with
  `BASTION_RECORDING_RETENTION` (default `off`, which keeps everything and
  stays up); Helm has a CronJob behind `recordingRetention.enabled`
  (default false, `olderThan: 400d` when enabled, daily at 03:47). The
  administrator chooses the duration that matches their legal obligations.

## Consequences

- A recording past the retention is gone for good, its object included;
  an administrator who must keep it longer sets a longer duration, or
  Object Lock on the bucket, before enabling the purge.
- On a versioned bucket a deletion only adds a delete marker; the older
  versions stay until the bucket's own lifecycle rules remove them. The
  deployment guide says so.
- The duration is per installation, not per organization; a per
  organization setting can come later without changing the purge.

## Alternatives considered

- **Bucket lifecycle rules alone.** Would delete objects without the
  database knowing: replays would fail with a storage error and the
  history would not say a recording was purged. Still usable alongside,
  for older versions.
- **Deleting the rows.** Loses the trace that a recording existed;
  rejected, as for the audit.
- **On by default (400 days, like the audit).** Rejected: deleting
  recordings cannot be undone, and the right duration depends on each
  customer's obligations.
