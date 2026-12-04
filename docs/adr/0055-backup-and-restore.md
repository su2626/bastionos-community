# ADR-0055: Backup and restore, scripted and rehearsed

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0051](0051-compose-stack-survives-restart.md) (the bundled
  OpenBao keeps its data), [ADR-0052](0052-recordings-kept-over-a-gateway-restart.md)
  (recordings not settled), [ADR-0007](0007-openbao.md) (OpenBao)

## Context

BastionOS keeps its state in three places that only make sense together:
PostgreSQL (users, assets, accounts, policies, the audit trail, the rows of
recordings), OpenBao (account secrets, directory and SSO secrets, the
Transit keys that open recordings) and object storage (the recordings).
Two keys outside them open the rest: the MFA seed key and, on the Compose
stack, OpenBao's unseal key. A restore that brings back one place without
the others gives accounts without passwords, or recordings nobody can
open. EP-HA-02 asks for backup and restore automation and a rehearsed
restore into a fresh environment; nothing existed.

## Decision

- **Two scripts for the Compose stack.** `scripts/compose-backup.sh` writes
  a directory:
  - `postgres.dump` (`pg_dump`, a consistent snapshot while the stack runs)
    and `postgres-roles.sql` (the roles, without passwords);
  - `openbao.snap` (a raft snapshot of the bundled OpenBao, taken with the
    stack's root token passed through the environment);
  - `objects.tar` (the bundled SeaweedFS, stopped for the time of the copy:
    recordings that end meanwhile wait on the gateways, ADR-0048 and
    ADR-0052);
  - `secrets.tar.gpg` (`deploy/compose/.secrets`, encrypted with a
    passphrase, see below);
  - a `MANIFEST` with the versions and a SHA-256 per file.

  `scripts/compose-restore.sh` restores it into a stack whose data is
  empty: secrets (if the machine has none), object storage, PostgreSQL,
  then OpenBao (initialized, then the snapshot restored over it), then the
  whole stack. `openbao-bootstrap` hands new AppRole secret IDs to the
  services, and migrations find the schema up to date.
- **The restore never deletes.** It refuses when a checksum does not match
  the manifest, when PostgreSQL already holds a schema, when object storage
  or the bundled OpenBao is not empty, or when the machine's secrets differ
  from the backup's. It checks all of this before it writes anything.
  Removing old data is the operator's decision, made before the restore.
- **Secrets encrypted and apart.** The secrets together with the other
  files open every secret of the stack.
  - **Encrypted with a passphrase** (decision of the product owner,
    2026-11-20). GnuPG, AES-256, with a key derived by iterated and salted
    SHA-512, and an integrity check.
  - **Where the passphrase comes from.** It is read from
    `BASTION_BACKUP_PASSPHRASE_FILE`, or asked twice on the terminal. It
    needs at least 12 characters. It is never on a command line, in the
    environment, or in the backup.
  - **Storing it.** The script, the manifest and the guide tell whoever
    creates the installation to store the passphrase in a vault. Without
    it, a backup cannot be restored.
  - **At restore.** A wrong passphrase, or an altered file, stops the
    restore before it writes anything. Backups taken before this change
    (`secrets.tar` in clear) are restored only with
    `--allow-plain-secrets`.
  - **The whole backup is authenticated (1.5.3).** `MANIFEST.gpg` is the
    list of the files' SHA-256, encrypted with the same passphrase. The
    restore decrypts it first, checks every file against it and refuses
    unlisted files; a backup without it is restored only with
    `--allow-unauthenticated`. The secrets archive is reduced to plain
    files written anew (600 or 644), and the roles file to the statements
    `pg_dumpall --roles-only` writes, replayed with `ON_ERROR_STOP`.
  - **Kept apart.** The manifest and the guide still say to keep the
    secrets on another medium, in another place.
- **Not saved:** Valkey (console sessions, rebuilt), NATS (events in
  flight), the AppRole identity files (reissued), and the gateways'
  recordings directories. A recording not yet stored at the time of the
  backup is in neither object storage nor the backup.
- **Production (Helm, external services) is documented, not scripted.**
  - PostgreSQL: continuous archiving with point-in-time recovery, or the
    operator's managed backups.
  - OpenBao: `bao operator raft snapshot save` on the customer's cluster,
    by its team.
  - Object storage: versioning and replication of the bucket, with Object
    Lock if the recordings are evidence.
  - The MFA seed key Secret, the SSH host key Secret and the internal TLS
    material: backed up with the cluster's secrets, apart from the data,
    and encrypted, as on Compose (the guide gives the `gpg` command), or
    with the operator's own tool.

  A restore brings these back to points in time close to one another:
  PostgreSQL rows without their object, or secrets newer than their row,
  are reported, not silently used. Both cases already exist: `409
  RECORDING_CORRUPT` and a failed sign-in.
- **A drill proves it.** `TestFailureDrills/restored_from_a_backup`
  (`scripts/ha-drills.sh`) runs the following sequence:
  1. records a session;
  2. backs the stack up while it runs, its secrets encrypted, and checks
     that they are not in clear;
  3. removes every container and volume of the stack;
  4. tries a restore with a wrong passphrase, which must stop before it
     writes anything, then restores with the right one;
  5. checks that the control plane is ready with every check ok, that SSH
     sign-in works through both gateways with the account's stored
     password, that the earlier recording replays, and that a new one is
     stored.

## Consequences

- A Compose installation can be moved to another machine, or rebuilt after
  a lost disk, with two commands and the backup. It was measured at 48 to 52 s of
  restore on the test stack.
- RPO is the time between two backups. Scheduling them (cron, systemd
  timer) is the operator's. The guide gives an example.
- Object storage stops for the time of its copy: about a second on a test
  stack, longer with many recordings. Recordings wait meanwhile and are not
  lost.
- An external OpenBao or object storage is not in the backup. The script
  says so when it skips them.

## Edition

Community: backup and restore are part of the core.
