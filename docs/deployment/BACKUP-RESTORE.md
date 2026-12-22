# Backup and restore

[ADR-0055](../adr/0055-backup-and-restore.md). The state of BastionOS lives
in three places that are restored together, plus the keys that open them:

| What | Where | Holds |
|---|---|---|
| Database | PostgreSQL | users, organizations, roles, assets, accounts (not their secrets), policies, audit trail, recording rows |
| Secrets | OpenBao | account secrets, directory and SSO secrets, audit export secrets, Transit keys of recordings (and of second factors with `BASTION_MFA_SEAL=openbao`) |
| Recordings | object storage | the encrypted recordings |
| Keys | files or Secrets | MFA seed key, SSH host key, internal TLS; on the Compose stack OpenBao's unseal key and root token |

## Compose

### Back up

```sh
./scripts/compose-backup.sh                 # into backups/<UTC time>/
./scripts/compose-backup.sh /mnt/nas/bastionos-$(date +%F)
```

The stack keeps running. PostgreSQL and OpenBao are saved while they
answer. SeaweedFS stops for the few seconds of its copy, and recordings
that end meanwhile wait on the gateways and are stored after.

The directory holds `postgres.dump`, `postgres-roles.sql`, `openbao.snap`,
`objects.tar`, `secrets.tar.gpg`, a `MANIFEST` and `MANIFEST.gpg`, and
`modules/<db>.dump` for each premium module database (ADR-0117).

**The backup is authenticated with the same passphrase.** `MANIFEST` lists
the SHA-256 of every file of the backup. `MANIFEST.gpg` is that list
encrypted with the passphrase: only who knows the passphrase can produce
it. The restore trusts `MANIFEST.gpg` and nothing else, so a file that was
altered, added or replaced after the backup is refused. The clear
`MANIFEST` is only there to be read.

**The secrets are encrypted with a passphrase.** `secrets.tar.gpg` holds
`deploy/compose/.secrets`: OpenBao's unseal key, the MFA seed key and the
passwords. It is encrypted with GnuPG: AES-256, with a key derived from
the passphrase by iterated and salted SHA-512, and an integrity check on
decryption.

> **Whoever creates the installation must store the passphrase in a vault**
> (a password manager, a safe, the OpenBao of another installation), away
> from the backups. The passphrase is never in the backup. Without it,
> the backup cannot be restored, and nobody can recover it.

The script asks for the passphrase twice on the terminal. It needs at
least 12 characters. For a scheduled backup, give it a file holding the
passphrase, readable by its owner only:

```sh
install -m 600 /dev/null /etc/bastionos/backup-passphrase   # then write the passphrase in it
BASTION_BACKUP_PASSPHRASE_FILE=/etc/bastionos/backup-passphrase ./scripts/compose-backup.sh
```

The passphrase is never given on a command line or in the environment,
where other processes can read it. `gpg` (GnuPG) must be installed: on
Debian or Ubuntu, `apt install gnupg`.

**Keep `secrets.tar.gpg` apart from the other files too** (another medium,
another place). The encryption is one barrier; keeping it apart is
another.

With stacked Compose files, give the same command the stack runs with:

```sh
BASTION_COMPOSE="docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.demo-ldap.yaml" \
  ./scripts/compose-backup.sh
```

An example schedule, a nightly cron entry:

```
15 2 * * * cd /opt/bastionos && BASTION_BACKUP_PASSPHRASE_FILE=/etc/bastionos/backup-passphrase ./scripts/compose-backup.sh "/backup/bastionos/$(date +\%F)" >>/var/log/bastionos-backup.log 2>&1
```

### Restore

On a machine with the repository and the images, and **no data**:

```sh
./scripts/compose-restore.sh /path/to/backup
```

- The script asks for the backup's passphrase, or reads it from
  `BASTION_BACKUP_PASSPHRASE_FILE`. With a wrong passphrase, or an altered
  `secrets.tar.gpg` or `MANIFEST.gpg`, it stops before writing anything.
  A file that GnuPG can read but that was not encrypted with the
  passphrase and integrity-checked (a bare, unencrypted OpenPGP packet)
  is refused the same way.
- It decrypts `MANIFEST.gpg` first and checks every file of the directory
  against it, before it reads anything else. It refuses a file whose
  checksum differs, a file that is not listed, and anything that is not a
  regular file.
- If `deploy/compose/.secrets` is absent, it is taken from the backup
  once the backup is authenticated and the secrets archive checked, and
  before PostgreSQL starts (it reads its password there). If a check
  below then fails, the `.secrets` the restore created is removed again.
  If it is present, it must be the backup's: a file that differs is never
  overwritten. Only
  regular files and directories with plain names are accepted from the
  secrets archive (no link, no setuid bit), and they are written anew:
  mode 600, or 644 for the files the archive lets everyone read
  (certificates and AppRole files that the non-root containers read),
  owned by who runs the restore.
- The script checks everything before it writes anything. It refuses to run
  when:
  - `MANIFEST.gpg` is missing, or a file does not match it;
  - `postgres-roles.sql` holds anything else than what
    `pg_dumpall --roles-only --no-role-passwords` writes (`CREATE ROLE`,
    `ALTER ROLE`, `GRANT`, `SET`, comments): a `psql` meta-command, a
    password, any other statement;
  - PostgreSQL already holds a schema;
  - object storage holds files;
  - the bundled OpenBao is already initialized.
- The roles are replayed with `psql -X -v ON_ERROR_STOP=1`: an error stops
  the restore. The roles the cluster already has are not created again.

**Backups taken by an older version.** A backup taken before 1.5.3 has no
`MANIFEST.gpg`, and a backup taken before the secrets were encrypted has
a clear `secrets.tar`. Nothing proves who wrote their files: whoever could
write where they were kept chooses the restored data, the keys of the
bastion, and SQL run as the PostgreSQL superuser. The restore refuses
them unless you say so, and warns:

```sh
./scripts/compose-restore.sh --allow-unauthenticated /path/to/backup                        # no MANIFEST.gpg
./scripts/compose-restore.sh --allow-unauthenticated --allow-plain-secrets /path/to/backup  # and a clear secrets.tar
```

`BASTION_RESTORE_ALLOW_UNAUTHENTICATED=1` and
`BASTION_RESTORE_ALLOW_PLAIN_SECRETS=1` do the same, and
`bastionos restore` takes the same two options. Use them only for a
backup that stayed where only you can write, and take a new backup once
restored. The checks on the secrets archive and on the roles file apply
in every case.

- The passphrase authenticates the backup; it does not hide the data:
  `postgres.dump`, `openbao.snap` (itself encrypted by OpenBao's keyring)
  and `objects.tar` are stored as they are. Keep backups where only you
  can read and write (W5-SECRETS-01 in
  [PENTEST-2026-11-30](../security/PENTEST-2026-11-30.md)).
- It never deletes. To restore over an existing stack, remove its data
  first, knowingly:

  ```sh
  docker compose -f deploy/compose/compose.yaml down -v   # removes every volume of the stack
  ./scripts/compose-restore.sh /path/to/backup
  ```

The script restores, in this order: the secrets (on a machine that has
none), object storage, PostgreSQL (roles, then
the dump), and OpenBao (initialized, then the snapshot restored over it).
Then it starts the stack: `openbao-bootstrap` issues new AppRole secret
IDs, and migrations find the schema up to date.

Measured on the test stack: 48 to 52 s from the start of the restore to a ready
control plane ([FAILURE-DRILLS](../quality/FAILURE-DRILLS.md)).

### Restore a high-availability installation (three machines)

An everything-included installation (ADR-0146: two full hosts and a
witness) is restored on the first host, the one `bastionos ha init` ran
on; the two others then join it. Measured on three VMs (2026-12-21): about
10 minutes from the wipe to both full hosts serving again, most of it the
second host cloning PostgreSQL.

`.env` and `.secrets/` are files of each host, not volumes: they survive
`down -v`, so `bastionos ha init` is not run again and no `.env` is
edited. On the first host `BASTION_HA_ETCD_JOIN` is empty, so its etcd
starts a new one-member cluster; on the others it names the first host,
so theirs join it.

1. On the first host, a fresh backup (the passphrase file, or the terminal):

   ```sh
   sudo BASTION_BACKUP_PASSPHRASE_FILE=/path/to/passphrase bastionos backup
   ```

2. On each of the three machines, remove the stack and its volumes,
   knowingly:

   ```sh
   cd /var/dck/bastionos/deploy/compose   # the installation directory
   sudo docker compose down -v --remove-orphans
   ```

3. On the first host, start etcd **before** the restore, then restore.
   The restore starts PostgreSQL alone, and Patroni elects no primary
   without etcd: without this step it waits until it gives up.

   ```sh
   sudo docker compose up -d etcd      # wait until it is healthy (a few seconds)
   sudo BASTION_BACKUP_PASSPHRASE_FILE=/path/to/passphrase bastionos restore /path/to/backup
   ```

4. On the other full host, then on the witness:

   ```sh
   sudo bastionos apply
   ```

   The full host clones PostgreSQL from the first and becomes its replica;
   the witness's etcd and OpenBao join. `apply` sets the replication
   firewall again on each.

5. Check: `/readyz` of both full hosts is ready, `etcdctl member list`
   shows the three machines, the second full host is a replica
   (`select pg_is_in_recovery()` is true there), and the virtual IP
   answers. The license is in the restored database: it is not imported
   again.

Until the second full host is back, `seaweedfs-sync` on the first restarts
while it cannot reach its peer; it settles by itself.


- Console sessions (Valkey): users sign in again.
- Events in flight (NATS).
- AppRole identity files: issued again.
- The gateways' recordings directories. A recording not yet stored at the
  time of the backup is not in it.
- An external OpenBao or object storage (`compose.external-openbao.yaml`,
  your own S3). The script says so when it skips them. Back them up as
  below.

## Production (Helm, external services)

The services are the operator's, and so are their backups. Restore them to
points in time close to one another:

- **PostgreSQL**: continuous archiving with point-in-time recovery (or the
  provider's backups). `pg_dump` also works and is consistent.
- **OpenBao**: `bao operator raft snapshot save` on the cluster, by its
  team. It is restored on a cluster with the same seal (HSM, KMS).
- **Object storage**: versioning and replication of the bucket, plus Object
  Lock in compliance mode if the recordings are evidence.
- **Kubernetes Secrets**: the MFA seed key (`controlplane.mfa.seedKeySecret`),
  the SSH host key (`sshGateway.hostKeySecret`) and internal TLS, backed up
  apart from the data. Without the MFA seed key, every second factor has to
  be enrolled again ([MFA](../features/MFA.md)). Encrypt them as on
  Compose, with a passphrase kept in a vault, never in clear on a backup
  medium:

  ```sh
  kubectl -n bastionos get secret mfa-seed-key ssh-host-key -o yaml |
    gpg --symmetric --cipher-algo AES256 --s2k-digest-algo SHA512 --s2k-count 65011712 -o secrets.yaml.gpg
  gpg --decrypt secrets.yaml.gpg | kubectl apply -f -     # at the restore
  ```

  (or the operator's own tool: Velero with encrypted storage, sealed
  secrets, an external secrets manager).

`scripts/ha-kind.sh` rehearses this on kind (the `ha-kind` workflow):
`pg_dump` and the roles, a raft snapshot, a copy of the bucket's volume
and the Secrets are taken while BastionOS runs; BastionOS and every data
volume are deleted; the services start empty and are restored in this
order: Secrets, PostgreSQL (roles, then the dump), object storage, OpenBao
(a new one initialized, the snapshot restored over it with `-force`, then
unsealed with the backed-up cluster's key), then the chart is installed
again. An account, an OpenBao secret, the Transit keys and an object from
before must be found again. OpenBao's Kubernetes auth keeps working
because the restore is in the same cluster; on another cluster, write
`auth/kubernetes/config` again for it.

A row whose recording is missing or altered answers `409 RECORDING_CORRUPT`
at replay. A secret whose version is not in OpenBao fails the sign-in that
needs it. Neither is used silently.
