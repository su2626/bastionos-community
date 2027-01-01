# Recording retention

This page puts [ADR-0082](../adr/0082-recording-retention.md) into
practice. **By default, BastionOS keeps every session recording.** A purge
deletes recordings for good, so the duration is yours to choose, from your
legal and contractual obligations, before you turn it on.

## Turning it on

| Install | On | Off (default) |
|---|---|---|
| Helm | `recordingRetention.enabled: true`, `recordingRetention.olderThan: 180d` | `recordingRetention.enabled: false` |
| Compose | `BASTION_RECORDING_RETENTION=180d` | `BASTION_RECORDING_RETENTION=off` |

- **Helm** runs a CronJob, `<release>-bastionos-recording-retention`, at
  03:47 in the cluster's time zone (`recordingRetention.schedule`,
  `recordingRetention.timeZone`). It uses the migration job's database
  login (`externalServices.postgres.migrations`) and the recordings'
  object storage (`externalServices.s3`). Without a bucket, no CronJob is
  rendered.
- **Compose** runs the `recording-retention` service. It purges when it
  starts, then every 24 hours, and logs each run
  (`docker compose logs recording-retention`). With `off` it purges
  nothing and stays up.

Try a report first (below) to see how much would go.

## What a purge removes

For each organization, recordings that **ended** before the duration:

- **The object is deleted** from the bucket, then the recording is marked
  *purged* with the time. Its row stays, so the connection's recordings
  still list it, as *purged*, and its replay answers that it is no longer
  available.
- **Failed recordings** (never stored) are only marked.
- **Locked or refused objects are kept.** An object under Object Lock (a
  retention that has not ended, or a legal hold) is not deleted, nor one
  the bucket refuses (missing rights): the recording stays stored, the run
  reports it (`refused`, `error`) and the next run tries again.
- Each batch adds an `admin.recording_retention.purged` event to the
  audit chain, with the count, the bytes and the cut-off.

On a **versioned bucket**, a deletion only adds a delete marker: the
previous versions stay until the bucket's lifecycle rules expire
noncurrent versions. Add such a rule if the data must really go. Erasing
the history of a deleted asset does delete every version
([INVENTORY](../features/INVENTORY.md#deleting-an-asset)).

## Requirements

- **Database login.** The login must own the schema, as the migration
  user does. The application role may not change recordings.
- **Object storage.** The same `BASTION_S3_*` settings as the gateways,
  with the rights to read and delete objects (`s3:GetObject`,
  `s3:DeleteObject`) and, on a bucket with Object Lock, to read their locks
  (`s3:GetObjectRetention`, `s3:GetObjectLegalHold`): without them a locked
  object looks unlocked, and S3 hides it behind a delete marker. OpenBao is
  not needed.

## Running it

Report only, this changes nothing:

```sh
docker compose run --rm controlplane recordings purge --older-than 180d
```

Purge:

```sh
docker compose run --rm controlplane recordings purge --older-than 180d --apply
```

- `--org <slug>` limits the purge to one organization.
- The output gives, for each organization, `due` and `due_bytes` (before
  the run), `purged` and `purged_bytes`, and `refused` with the last
  `error`.
- Exit codes: 3, the bucket refused at least one deletion; 2, invalid
  arguments; 1, another failure.
- `--repeat 24h` runs it again at that interval until stopped (at least
  one hour): this is the Compose schedule.

A Kubernetes Job fails (exit code 3) when the bucket refuses a deletion:
alert on failed Jobs of `app.kubernetes.io/component: recording-retention`.
To run it now: `kubectl create job --from=cronjob/<release>-bastionos-recording-retention recording-retention-now`.
