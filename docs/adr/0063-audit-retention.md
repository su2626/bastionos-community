# ADR-0063: Retention of audit events

- Status: Accepted (2026-11-20).
  Default duration and schedule chosen by the product owner on 2026-11-20:
  400 days, purged once a day
- Date: 2026-11-20
- Builds on: [ADR-0021](0021-audit-event-store.md) (one hash chain per
  organization, append-only for the application),
  [ADR-0050](0050-audit-export.md) (export cursors),
  [ADR-0054](0054-signed-audit-checkpoints.md) (signed checkpoints, anchor
  in OpenBao), [ADR-0061](0061-audit-relay-to-jetstream.md)

## Context

The audit table only grows. EP-AUD-05 plans retention policies, and three
earlier decisions set its limits:

- ADR-0021: retention deletes whole prefixes of a chain, and runs as the
  schema owner (the application role may only insert and read).
- ADR-0050: an event no export destination has received yet is never
  purged.
- ADR-0054: retention keeps a checkpoint as the anchor of the first event
  kept, and verification then starts from it.

ADR-0054 protects the chain from someone who can write to the database.
Retention must not reopen that door. If a missing prefix were accepted
whenever the first event kept is signed, deleting old events would go
unnoticed. Purging is also the one step in BastionOS that destroys audit
data. That is why the duration and the schedule were left to the product
owner, who chose 400 days, purged once a day.

## Decision

- **A command, run by the schema owner.** The command is
  `controlplane audit purge --older-than <days>d [--org <slug>]
  [--apply]`.
  - It needs the database login that owns the schema (the migration
    user) and the control plane's OpenBao identity.
  - Without `--apply`, it only reports what it would purge for each
    organization.
  - The duration must be at least one day. `--older-than off` keeps every
    event.
  - **Scheduled by default: 400 days, once a day.** The Helm chart runs a
    CronJob (`auditRetention`, 03:17 by default) as the migration login,
    with the control plane's service account for OpenBao. The Compose
    stack runs an `audit-retention` service: the command with
    `--repeat 24h` purges at start and then every 24 hours, since the
    images have no cron. `auditRetention.enabled: false` or
    `BASTION_AUDIT_RETENTION=off` turns it off; `auditRetention.olderThan`
    or `BASTION_AUDIT_RETENTION` changes the duration.
  - The chart schedules nothing without OpenBao, which retention needs.
- **What may be purged.** For each organization, the purge deletes the
  events below a cut point F. F is the latest signed checkpoint that meets
  all of these:
  - every event before it is older than the duration;
  - every event before it was received by every export destination of
    the organization. That covers active, disabled and failing
    destinations: an event owed to a destination stops the cut, and
    removing the destination releases it. "Owed" means after the
    destination's cursor and recorded from its start. Category filters are
    not used to narrow it down; the cursor passes over the events a
    filter skips;
  - it is not past the latest signed event kept in OpenBao.

  Events from F onward stay. The event at F carries the hash that the
  checkpoint signs. Checkpoints below F go with the events they sign.
- **Only an intact chain is purged.** Before deleting, the command verifies
  the organization's chain, its checkpoints with the public keys from
  OpenBao, and its anchor (ADR-0054). If any of them is broken, the purge
  of that organization is refused: retention never destroys evidence of
  tampering.
- **A mark outside the database.** Before deleting, the command records F
  in OpenBao KV (`orgs/<system organization>/audit-retention/<organization>`).
  The mark only ever increases. The deletion and an
  `admin.audit_retention.purged` event (the cut point, the number of
  events purged, the duration) then commit in one transaction. That
  transaction first locks the export destinations (`SHARE` mode: none is
  created, rescoped or removed until the purge commits, and the cut sees
  every destination committed before it), then the chain's lock, so
  appends wait for it. A checkpoint is stored under the chain's lock too,
  and only while the event it signs is still stored: a replica signing
  during a purge cannot recreate a checkpoint of a purged event.
- **Verification from the first event kept.**
  - When the chain no longer starts at 1, its first event must carry a
    valid checkpoint that signs its hash.
  - Online (console, API), that first event must also be at or before the
    mark in OpenBao. Removing events past what retention purged therefore
    still shows as broken.
  - The offline verifier (`controlplane audit verify --keys`) does not
    read OpenBao. It accepts a prefix cut at a signed checkpoint and
    prints the first event kept, so that it can be compared with the
    purge events received by the destinations.
  - Without signing keys, a chain that does not start at 1 is broken.
    Retention needs signed checkpoints and refuses to run without them.
- **Not in this decision.** The retention of session recordings (object
  storage, Object Lock and lifecycle rules of the bucket), a duration per
  organization, and a region's legal minimum (D-4) come later.

## Consequences

- An installation keeps its events at least 400 days by default, and
  longer when a destination lags. On upgrade, the events older than 400
  days are purged at the first run: an operator who must keep them longer
  sets the duration, or turns retention off, before upgrading.
- A scheduled run that is refused (a chain that does not verify) fails the
  Kubernetes Job (exit code 3) or logs an error in Compose, and the next
  run tries again. A destination left
  disabled holds the cut until it is removed; the dry run says which
  destination does.
- The cut stops at a checkpoint, so up to one checkpoint interval (one
  minute, or one hour without new events) of older events stays beyond
  the duration.
- The purge is itself audited and exported, so a SIEM keeps a record of
  each cut, outside the installation.
- The product owner chose the default (2026-11-20): 400 days, past a year
  of audits, purged daily by the Helm chart and the Compose stack.
