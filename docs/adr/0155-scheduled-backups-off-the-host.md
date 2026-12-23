# ADR-0155: Scheduled backups copied off the host (S3, SFTP, a mounted directory)

- Status: Accepted
- Date: 2026-12-21
- Builds on: [ADR-0055](0055-backup-and-restore.md)

## Context

`bastionos backup` (ADR-0055) writes a backup into `backups/` on the host
itself, when someone runs it and types the passphrase. A host that is lost
takes its backups with it, and nothing runs them on time. JumpServer's
host console offers scheduled backups of the database, the configuration,
the logs and the session replays to a remote store; operators expect the
same.

A second OpenBao kept in sync was considered to protect the secrets: open
source OpenBao has no replication, a copy tool would miss policies, PKI and
Transit keys, and every secret would sit in clear in a second vault to
unseal and protect. The OpenBao snapshot of the backup already holds all
of it, encrypted by OpenBao's keyring.

In a backup directory, `postgres.dump`, `objects.tar` and the logs are not
encrypted (only the secrets, the configuration and the MANIFEST are): fine
on the host, not on someone else's storage.

## Decision

1. **What is saved can be chosen**: `database` (PostgreSQL and the premium
   modules' databases), `data` (OpenBao), `config` (`.env`, Compose
   overrides, encrypted), `logs` (the services' logs Docker kept, since
   the previous run) and `recordings` (object storage). Default: all. The
   secrets and the MANIFEST are always written; a restore needs
   `database` and `data`, and the backup says so when one is missing.
2. **The copy off the host is one file encrypted with the passphrase**: the
   whole backup directory, tar then GnuPG (AES-256, same parameters as the
   secrets). The target never sees anything in clear, the database
   included. The archive is named `bastionos-<UTC time>.tar.gpg`.
3. **Targets**: an S3-compatible bucket (multipart past 16 MiB parts, so no
   size limit), an SFTP server (a key or a password; the server's host key
   is read once, confirmed by the operator, then pinned by its SHA-256
   fingerprint: another key is refused), or a directory mounted on the
   host (a NAS, a disk; refused inside the installation directory).
4. **The transfer runs in the control plane's image**
   (`controlplane backup-target check|host-key|put|list|get|delete`,
   `libs/go/platform/backuptarget`), started by the host's `bastionos`
   command in a one-shot container: no tool to install on the host. It
   receives the archive, the target's settings and its credentials
   (files, read-only), never the passphrase.
5. **Unattended backups keep the passphrase on the host**, in
   `.backup/passphrase` (mode 600, owner only), with the target's
   credentials, outside `.secrets/` and so never in a backup. It is
   chosen once, by `bastionos backup passphrase` or the first
   `bastionos backup schedule`, which warns that it must be kept in a
   vault and asks the operator to confirm it is. Every backup ends with
   the same warning. The host already holds OpenBao's unseal key, so the
   passphrase there weakens nothing the host did not already hold.
6. **Schedule**: `bastionos backup schedule hourly|daily|weekly` writes a
   systemd timer (`bastionos-backup.timer`, persistent) or, without
   systemd, `/etc/cron.d/bastionos-backup`. One run at a time (`flock`).
7. **Retention by count** on both sides: `--keep N` archives off the host
   (default 48 hourly, 30 daily, 12 weekly), `--keep-local N` backup
   directories on it (default 1). Only names this command writes are
   removed, the newest never. A bucket's own Object Lock or lifecycle
   rules still apply.
8. **The way back**: `bastionos backup list`, then `bastionos backup fetch
   NAME` decrypts and unpacks an archive (one directory of plain files)
   for `bastionos restore`, which checks it against its `MANIFEST.gpg` as
   before. The restore hands the backup's configuration to the operator
   (`deploy/compose/restored-config-<time>/`) without applying it.
9. **Status**: `.backup/last-run` records each run (time, result, step that
   failed, archive, size); `bastionos backup status` and `bastionos
   status` show it.
10. **Community**: backups are a core requirement (ADR-0098).

## Consequences

- A lost host no longer takes its backups with it, and backups run on
  time without anyone typing the passphrase.
- The `recordings` part stops SeaweedFS for the time of its copy, at every
  run (ADR-0055): with many recordings and an hourly schedule, choose the
  parts (`--only database,data,config,logs`) or a daily schedule.
- Each run is a full backup; there is no incremental copy.
- The passphrase stays the operator's to keep: a passphrase changed later
  does not re-encrypt the archives already sent, which keep the old one.
- On a high-availability installation, schedule the backups on the first
  host (a joined host has no root token to snapshot OpenBao, ADR-0150).
