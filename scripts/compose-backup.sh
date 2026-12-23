#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Backup of a Compose stack (ADR-0055; docs/deployment/BACKUP-RESTORE.md).
#
#   ./scripts/compose-backup.sh [directory]
#
# Writes, into a new directory (default backups/<UTC time>):
#
#   postgres.dump    PostgreSQL, pg_dump custom format (a consistent snapshot
#                    taken while the stack runs), and postgres-roles.sql, its
#                    roles without passwords
#   modules/<db>.dump  the database of each premium module this
#                    PostgreSQL holds (ADR-0117), same format
#   openbao.snap     the bundled OpenBao, raft snapshot: account secrets,
#                    AppRoles, Transit keys (absent with an external OpenBao,
#                    which its own team backs up)
#   objects.tar      the bundled object storage (SeaweedFS), stopped for the
#                    time of the copy: recordings wait on the gateways
#                    meanwhile (ADR-0048, ADR-0052)
#   secrets.tar.gpg  deploy/compose/.secrets, encrypted with a passphrase:
#                    the keys that open the rest (OpenBao unseal key, MFA
#                    seed key, passwords)
#   config.tar.gpg   the installation's configuration (deploy/compose/.env,
#                    compose overrides), encrypted with the passphrase
#   logs/<service>.log.gz  the services' logs Docker kept (by default the
#                    last 24 hours, BASTION_BACKUP_LOGS_SINCE)
#   MANIFEST         what was saved, versions, SHA-256 of each file
#   MANIFEST.gpg     the same MANIFEST, encrypted with the passphrase: the
#                    copy the restore trusts. Only who knows the passphrase
#                    can produce it, so a file altered, added or replaced
#                    in the backup is refused at restore
#
# The passphrase is read from BASTION_BACKUP_PASSPHRASE_FILE, or asked on
# the terminal (scripts/backup-passphrase.sh). It is never in the backup:
# store it in a vault. Without it, the backup cannot be restored.
#
# BASTION_BACKUP_PARTS chooses what is saved (ADR-0155), a comma-separated
# list of: database (PostgreSQL), data (OpenBao), config, logs, recordings
# (object storage). Default: all of them. The secrets and the MANIFEST are
# always written. A restore needs database and data.
#
# BASTION_BACKUP_ARCHIVE=FILE also writes the whole backup directory as one
# file encrypted with the passphrase (ADR-0155): the copy sent off the
# host, where nothing of it, the database included, is in clear.
#
# BASTION_COMPOSE overrides the Compose command (for stacked files), e.g.
#   BASTION_COMPOSE="docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.ha.yaml"
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
read -r -a compose <<<"${BASTION_COMPOSE:-docker compose -f $root/deploy/compose/compose.yaml}"
compose+=(--progress quiet)
secrets="$root/deploy/compose/.secrets"
out=${1:-$root/backups/$(date -u +%Y%m%dT%H%M%SZ)}

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
fail() { printf 'backup: %s\n' "$*" >&2; exit 1; }
running() { [ -n "$("${compose[@]}" ps -q --status running "$1" 2>/dev/null)" ]; }

all_parts="database data config logs recordings"
parts=" $(printf '%s' "${BASTION_BACKUP_PARTS:-$all_parts}" | tr ',' ' ') "
for p in $parts; do
  case " $all_parts " in *" $p "*) ;; *) fail "BASTION_BACKUP_PARTS: $p? ($all_parts)" ;; esac
done
part() { case $parts in *" $1 "*) return 0 ;; esac; return 1; }
archive=${BASTION_BACKUP_ARCHIVE:-}
[ -z "$archive" ] || [ ! -e "$archive" ] || fail "$archive already exists"

# In a bundled high-availability installation PostgreSQL is run by Patroni:
# its unix socket is under /tmp/bastionos-ha, not the default
# /var/run/postgresql, and a socket connection needs the login password.
# Elsewhere the default socket works without one. pgx wraps the postgres
# client calls with the right environment in both cases; the password is
# passed through the environment (-e PGPASSWORD with no value), never on a
# command line.
pg_env=()
if grep -qx 'BASTION_HA_BUNDLED=yes' "$root/deploy/compose/.env" 2>/dev/null; then
  PGPASSWORD=$(cat "$secrets/postgres_password") || fail "cannot read the PostgreSQL password"
  export PGPASSWORD
  pg_env=(-e PGHOST=/tmp/bastionos-ha -e PGPASSWORD)
fi
pgx() { "${compose[@]}" exec -T ${pg_env[@]+"${pg_env[@]}"} postgres "$@"; }
# shellcheck source=scripts/backup-passphrase.sh
. "$root/scripts/backup-passphrase.sh"

[ ! -e "$out" ] || fail "$out already exists"
umask 077
# The passphrase first, before anything is stopped or written.
backup_gpg_setup
trap backup_gpg_cleanup EXIT
backup_passphrase confirm
mkdir -p "$out"
# Whatever ends the script (an error, Ctrl-C, a TERM), object storage is
# started again if the backup stopped it, and an unfinished backup is said
# to be incomplete.
finished=false
storage_stopped=false
on_exit() {
  backup_gpg_cleanup
  if $storage_stopped; then "${compose[@]}" start seaweedfs >/dev/null 2>&1 || log "could not start SeaweedFS again: start it"; fi
  $finished || log "backup failed or interrupted; $out is incomplete"
  [ -z "$archive" ] || rm -f -- "$archive.part"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

# PostgreSQL.
migration=""
if part database; then
  running postgres || fail "postgres is not running (an external PostgreSQL is backed up by its operator)"
  log "PostgreSQL: roles and pg_dump"
  # Roles are not in a database dump (bastionos_app, which the runtime acts
  # as); their passwords are not saved: the login role's is in the secrets.
  pgx pg_dumpall -U bastionos --roles-only --no-role-passwords >"$out/postgres-roles.sql"
  pgx pg_dump -U bastionos -d bastionos --format=custom --no-owner >"$out/postgres.dump"
  # No 2>/dev/null here: a connection error must stop the backup, not pass
  # for an empty schema or quietly skip the module databases below.
  migration=$(pgx psql -U bastionos -d bastionos -tAc \
    "select coalesce(max(version)::text, '') from schema_migrations")
  # The premium modules' databases (compose.premium.yaml), when they exist:
  # access requests, rotation schedules, discovery sources, campaigns and
  # their evidence, drills, detections. One query lists those present, so a
  # connection error fails here rather than skipping them silently.
  module_dbs="access_workflow secrets_autopilot infrastructure_discovery compliance_center operations_ha security_intelligence"
  module_in=$(printf "'%s'," $module_dbs); module_in=${module_in%,}
  present=$(pgx psql -U bastionos -d bastionos -tAc \
    "select datname from pg_database where datname in ($module_in)" | tr '\n' ' ')
  for db in $module_dbs; do
    case " $present " in
      *" $db "*)
        mkdir -p "$out/modules"
        log "PostgreSQL: pg_dump of the module database $db"
        pgx pg_dump -U bastionos -d "$db" --format=custom --no-owner >"$out/modules/$db.dump"
        ;;
    esac
  done
else
  log "PostgreSQL: not chosen (BASTION_BACKUP_PARTS), skipped"
fi
# The PostgreSQL password is no longer needed; drop it from the environment.
[ ${#pg_env[@]} -eq 0 ] || unset PGPASSWORD

# OpenBao: a raft snapshot, taken with the stack's root token, which is
# passed through the environment, never on a command line.
if ! part data; then
  log "OpenBao: not chosen (BASTION_BACKUP_PARTS), skipped"
elif running openbao && grep -qx 'BASTION_HA_JOINED=yes' "$root/deploy/compose/.env" 2>/dev/null; then
  # A host that joined a high-availability installation holds no root
  # token (ADR-0150): its OpenBao is a member of the cluster, whose
  # snapshot the first host's backup takes.
  log "OpenBao: member of the cluster, snapshot taken by the first host's backup"
elif running openbao; then
  log "OpenBao: raft snapshot"
  BAO_TOKEN=$(cat "$secrets/openbao_dev_root_token")
  export BAO_TOKEN
  "${compose[@]}" exec -T -e BAO_TOKEN openbao sh -c \
    'umask 077; f=$(mktemp); bao operator raft snapshot save "$f" >/dev/null && cat "$f"; rc=$?; rm -f "$f"; exit $rc' \
    >"$out/openbao.snap"
  unset BAO_TOKEN
  [ -s "$out/openbao.snap" ] || fail "empty OpenBao snapshot"
else
  log "OpenBao: not bundled here, skipped (back up the external OpenBao with its own procedure)"
fi

# Object storage: SeaweedFS is stopped while its directory is copied, so the
# copy is consistent. Recordings that end meanwhile wait on the gateways.
if ! part recordings; then
  log "object storage: not chosen (BASTION_BACKUP_PARTS), skipped"
elif [ -n "$("${compose[@]}" ps -q seaweedfs 2>/dev/null)" ]; then
  log "object storage: stopping SeaweedFS for the copy"
  if running seaweedfs; then
    storage_stopped=true
    "${compose[@]}" stop seaweedfs >/dev/null
  fi
  stopped=$(date +%s)
  "${compose[@]}" run --rm --no-deps -T --entrypoint tar seaweedfs -C /data -cf - . >"$out/objects.tar"
  if $storage_stopped; then
    "${compose[@]}" start seaweedfs >/dev/null
    storage_stopped=false
  fi
  log "object storage: copied, SeaweedFS stopped for $(( $(date +%s) - stopped )) s"
else
  log "object storage: not bundled here, skipped (the bucket is backed up by its operator)"
fi

# The keys that open the rest, encrypted with the passphrase.
log "secrets: deploy/compose/.secrets, encrypted"
tar -C "$secrets" -cf - . | backup_encrypt "$out/secrets.tar.gpg"

# The configuration of the installation: what the operator chose (.env)
# and the Compose files they added. The Compose files of the release come
# back with the same version.
if part config; then
  log "configuration: .env and compose overrides, encrypted"
  conf=()
  for f in .env registry.env compose.override.yaml compose.override.yml; do
    [ ! -f "$root/deploy/compose/$f" ] || conf+=("$f")
  done
  if [ ${#conf[@]} -gt 0 ]; then
    tar -C "$root/deploy/compose" -cf - -- "${conf[@]}" | backup_encrypt "$out/config.tar.gpg"
  else
    log "configuration: no .env here, skipped"
  fi
fi

# The services' logs, as far back as Docker keeps them or
# BASTION_BACKUP_LOGS_SINCE (a Docker duration such as 24h, or "all").
if part logs; then
  since=${BASTION_BACKUP_LOGS_SINCE:-24h}
  log "logs: the services' logs ($since)"
  mkdir -p "$out/logs"
  for s in $("${compose[@]}" ps -a --services 2>/dev/null); do
    case $s in *[!A-Za-z0-9_.-]*|'') continue ;; esac
    if [ "$since" = all ]; then
      "${compose[@]}" logs --no-color --timestamps "$s" 2>/dev/null | gzip -c >"$out/logs/$s.log.gz" || true
    else
      "${compose[@]}" logs --no-color --timestamps --since "$since" "$s" 2>/dev/null | gzip -c >"$out/logs/$s.log.gz" || true
    fi
  done
fi

{
  echo "BastionOS Compose backup (ADR-0055)"
  echo "taken: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "source: $(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  echo "schema migration: ${migration:-unknown}"
  echo "parts:$parts"
  echo
  echo "secrets.tar.gpg is encrypted with a passphrase that is not in the backup."
  echo "Store the passphrase in a vault: without it, this backup cannot be"
  echo "restored. Keep secrets.tar.gpg apart from the other files as well."
  echo
  (cd "$out" && for f in postgres.dump postgres-roles.sql modules/*.dump openbao.snap objects.tar secrets.tar.gpg config.tar.gpg logs/*.log.gz; do
    [ ! -e "$f" ] || sha256sum -- "$f"
  done)
} >"$out/MANIFEST"
# The MANIFEST, authenticated: encrypted with the same passphrase (GnuPG
# checks its integrity on decryption). The restore reads this copy, never
# the clear one, which is only there to be read by people.
backup_encrypt "$out/MANIFEST.gpg" <"$out/MANIFEST"

# The whole directory as one encrypted file, for the copy off the host.
if [ -n "$archive" ]; then
  log "archive: the whole backup, encrypted, into $archive"
  tar -C "$(dirname "$out")" -cf - "$(basename "$out")" | backup_encrypt "$archive.part"
  mv -- "$archive.part" "$archive"
fi
unset backup_pass

finished=true
log "backup written to $out"
ls -l "$out" >&2
{ part database && part data; } || { log "WARNING: this backup lacks the database or OpenBao (BASTION_BACKUP_PARTS): it cannot restore BastionOS on its own"; }
log "IMPORTANT: the passphrase of secrets.tar.gpg is not in the backup. Keep it in a vault: without it, the backup cannot be restored."
