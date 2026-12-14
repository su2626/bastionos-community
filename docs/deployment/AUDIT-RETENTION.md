# Audit retention

This page puts [ADR-0063](../adr/0063-audit-retention.md) into practice.
**By default, BastionOS keeps audit events 400 days and purges older ones
once a day**, in both the Helm chart and the Compose stack. Nothing is ever
purged that an export destination has not received, nor from a chain that
does not verify.

> **Upgrading an installation that has events older than 400 days?** The
> first scheduled run purges them. To keep them longer, set the duration
> (or turn retention off, below) before you upgrade.

## Changing the duration or turning it off

| Install | Duration | Off |
|---|---|---|
| Helm | `auditRetention.olderThan: 730d` | `auditRetention.enabled: false` |
| Compose | `BASTION_AUDIT_RETENTION=730d` | `BASTION_AUDIT_RETENTION=off` |

- **Helm** runs a CronJob, `<release>-bastionos-audit-retention`, at 03:17
  in the cluster's time zone (`auditRetention.schedule`,
  `auditRetention.timeZone`). It uses the migration job's database login
  (`externalServices.postgres.migrations`) and the control plane's service
  account for OpenBao. Without `externalServices.openbao.addr`, no CronJob
  is rendered: retention needs signed checkpoints.
- **Compose** runs the `audit-retention` service. It purges when it
  starts, then every 24 hours (`--repeat 24h`), and logs each run
  (`docker compose logs audit-retention`).

## What a purge removes

For each organization, a purge removes the oldest events, as a whole
prefix of the chain:

- **Old enough.** Only events older than the duration given are removed.
- **Already exported.** An event that an export destination has not
  received yet is kept. That holds for active, disabled and failing
  destinations alike. A disabled destination therefore holds the cut
  until it is deleted, and the report names it (`held_by`).
- **Signed.** The prefix ends at a signed checkpoint
  ([ADR-0054](../adr/0054-signed-audit-checkpoints.md)). The first event
  kept is the one that checkpoint signs, and verification starts from it.
- **Verified first.** The chain must verify before anything is removed.
  A broken chain is reported and left untouched.

Each purge adds an `admin.audit_retention.purged` event to the chain, with
the first event kept and the number of events removed. Export destinations
receive it too.

## Console sessions

The same job removes the console sessions that ended before the cut
([ADR-0126](../adr/0126-console-session-retention.md)): signed out,
revoked, or past their lifetime or idle limit. A session still named by a
terminal ticket, an ad hoc run, a live view or a share join is kept. This
happens only when no `--org` is given, since sessions belong to the
installation. Each run logs one line, `console sessions purge`, with
`due`, `kept` and `purged`. With retention off, every session is kept.

## Requirements

- **Signing.** Checkpoints must be signed: OpenBao must be configured,
  because the checkpoint key and the anchors live there. Without it, the
  command refuses to run.
- **Database login.** The login must own the schema, as the migration
  user does. The application role may not delete events.
- **OpenBao identity.** Use the control plane's identity (the same
  `BASTION_OPENBAO_*` settings). It reads the public keys and records the
  first event kept next to the anchor.

## Running it

To run it by hand. Report only, this changes nothing:

```sh
docker compose run --rm controlplane audit purge --older-than 400d
```

Purge:

```sh
docker compose run --rm controlplane audit purge --older-than 400d --apply
```

- `--org <slug>` limits the purge to one organization.
- The output gives, for each organization:
  - `first`: the first event before the purge;
  - `cut`: the first event kept;
  - `purged`: the number of events removed;
  - `due`: the number of events older than the duration;
  - `held_by`: the export destination that stopped the cut, when one did.
- Exit codes:
  - 3: a chain did not verify, and that organization was not purged;
  - 2: invalid arguments;
  - 1: another failure.

- `--repeat 24h` runs it again at that interval until stopped (at least
  one hour): this is the Compose schedule. A refused or failed run is
  logged, and the next one tries again.
- `--older-than off` keeps every event and exits (with `--repeat`, it
  waits until stopped).

A Kubernetes Job of the CronJob fails (exit code 3) when a chain does not
verify: alert on failed Jobs of `app.kubernetes.io/component:
audit-retention`. To run it now: `kubectl create job --from=cronjob/<release>-bastionos-audit-retention audit-retention-now`.

## Verifying afterwards

- **Console.** "Verify integrity" on the Audit page shows that verification
  starts at the first event kept ("from no. …"). If events past the purge
  are missing, it reports the chain as broken.
- **Offline.** `controlplane audit verify --keys` prints `first_seq`. It
  accepts a prefix cut at a signed checkpoint, because it does not read
  OpenBao. Compare `first_seq` with the last purge event your SIEM
  received.

## Backups

A restore brings back the database and OpenBao together
([BACKUP-RESTORE](BACKUP-RESTORE.md)), so the chain and the record of the
first event kept stay consistent. If an older database is restored next to
a newer OpenBao, the chain starts before the recorded mark. That verifies:
retention only checks that nothing past the mark is missing.
