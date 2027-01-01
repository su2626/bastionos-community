#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Restore of a Compose stack from a backup of scripts/compose-backup.sh
# (ADR-0055; docs/deployment/BACKUP-RESTORE.md), into an environment whose
# data is empty: a new machine, or after the data volumes were removed.
#
#   ./scripts/compose-restore.sh [--allow-unauthenticated] [--allow-plain-secrets] <backup directory>
#
# It never deletes anything. It refuses to run when PostgreSQL already holds
# a BastionOS schema, when the bundled OpenBao is already initialized, or
# when deploy/compose/.secrets differs from the backup's: removing the old
# data first is a decision left to the operator.
#
# A backup is trusted through its passphrase. MANIFEST.gpg, the list of the
# backup's files and their SHA-256, is encrypted with it: the restore
# decrypts it first, and refuses a file that does not match, a file that is
# not listed, and a backup without it. Two explicit choices open older
# backups, whose content nothing vouches for (restore them only when nobody
# else could write where they were kept):
#
#   --allow-unauthenticated  (or BASTION_RESTORE_ALLOW_UNAUTHENTICATED=1)
#       a backup without MANIFEST.gpg, taken before 1.5.3
#   --allow-plain-secrets    (or BASTION_RESTORE_ALLOW_PLAIN_SECRETS=1)
#       a backup whose secrets are a clear secrets.tar, taken before the
#       secrets were encrypted
#
# Order: the authenticated MANIFEST and the checksums, the secrets decrypted
# aside and checked, then installed if the machine has none (PostgreSQL
# needs its password to start; removed again if a check fails), checks
# that the data is empty, object storage, PostgreSQL (roles, then the
# dump), OpenBao (initialized, then the snapshot restored over it), then
# the whole stack; openbao-bootstrap hands new AppRole secret IDs to the
# services, migrations find the schema up to date.
#
# BASTION_COMPOSE overrides the Compose command, as for compose-backup.sh.
set -euo pipefail

usage="usage: compose-restore.sh [--allow-unauthenticated] [--allow-plain-secrets] <backup directory>"
allow_unauthenticated=false; allow_plain=false
[ "${BASTION_RESTORE_ALLOW_UNAUTHENTICATED:-}" != 1 ] || allow_unauthenticated=true
[ "${BASTION_RESTORE_ALLOW_PLAIN_SECRETS:-}" != 1 ] || allow_plain=true
in=""
while [ $# -gt 0 ]; do
  case $1 in
    --allow-unauthenticated) allow_unauthenticated=true ;;
    --allow-plain-secrets) allow_plain=true ;;
    --) shift; [ $# -eq 0 ] || in=$1; break ;;
    -*) printf '%s\n' "$usage" >&2; exit 2 ;;
    *) [ -z "$in" ] || { printf '%s\n' "$usage" >&2; exit 2; }; in=$1 ;;
  esac
  shift
done
[ -n "$in" ] || { printf '%s\n' "$usage" >&2; exit 2; }

root=$(cd "$(dirname "$0")/.." && pwd)
read -r -a compose <<<"${BASTION_COMPOSE:-docker compose -f $root/deploy/compose/compose.yaml}"
compose+=(--progress quiet)
secrets="$root/deploy/compose/.secrets"

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
fail() { printf 'restore: %s\n' "$*" >&2; exit 1; }
defined() { "${compose[@]}" config --services | grep -x "$1" >/dev/null; }
# shellcheck source=scripts/backup-passphrase.sh
. "$root/scripts/backup-passphrase.sh"

# In a bundled high-availability installation PostgreSQL (Patroni) listens on
# a unix socket under /tmp/bastionos-ha, not the default, and needs the login
# password. pgx carries the right environment in both cases; the password
# goes through the environment, never on a command line. (As for backups,
# see compose-backup.sh.)
pg_env=()
if grep -qx 'BASTION_HA_BUNDLED=yes' "$root/deploy/compose/.env" 2>/dev/null; then
  PGPASSWORD=$(cat "$secrets/postgres_password") || fail "cannot read the PostgreSQL password"
  export PGPASSWORD
  pg_env=(-e PGHOST=/tmp/bastionos-ha -e PGPASSWORD)
fi
pgx() { "${compose[@]}" exec -T ${pg_env[@]+"${pg_env[@]}"} postgres "$@"; }

[ -d "$in" ] || fail "$in: not a directory"
[ -s "$in/postgres.dump" ] || fail "$in: postgres.dump missing (a backup taken without the database part, --only, cannot restore BastionOS)"
# secrets.tar.gpg, encrypted with the backup's passphrase; a clear
# secrets.tar (backups taken before the secrets were encrypted) only when
# the operator asks for it: nothing says who wrote it.
if [ -s "$in/secrets.tar.gpg" ]; then
  encrypted=true
elif [ -s "$in/secrets.tar" ]; then
  $allow_plain || fail "$in: secrets.tar is not encrypted, so nothing proves it is yours. If this backup was taken before the secrets were encrypted and was kept where only you can write, run again with --allow-plain-secrets"
  encrypted=false
  log "WARNING: --allow-plain-secrets: $in/secrets.tar is NOT encrypted and NOT authenticated. Whoever could write it chooses the passwords, the MFA seed key and the OpenBao keys of the restored bastion."
else
  fail "$in: secrets.tar.gpg missing"
fi
if [ -s "$in/MANIFEST.gpg" ]; then
  authenticated=true
else
  $allow_unauthenticated || fail "$in: MANIFEST.gpg missing: nothing proves these files are the ones that were backed up. If this backup was taken by a version before 1.5.3 and was kept where only you can write, run again with --allow-unauthenticated"
  authenticated=false
  log "WARNING: --allow-unauthenticated: $in has no MANIFEST.gpg. Its files are NOT authenticated: whoever could write them chooses the restored data and the SQL run as the PostgreSQL superuser."
fi

umask 077
check=$(mktemp -d)
trap 'rm -rf "$check"; backup_gpg_cleanup' EXIT
mkdir "$check/secrets"
if $encrypted || $authenticated; then
  backup_gpg_setup
  backup_passphrase once
fi

# 1. The MANIFEST, before any other file is read: the copy the passphrase
#    authenticates, every file checked against it, no file besides.
if $authenticated; then
  backup_decrypt "$in/MANIFEST.gpg" >"$check/MANIFEST"
  manifest="$check/MANIFEST"
elif [ -f "$in/MANIFEST" ]; then
  manifest="$in/MANIFEST"
else
  manifest=""
fi
if [ -n "$manifest" ]; then
  sed -n '/^[0-9a-f]\{64\}  /p' "$manifest" >"$check/sums"
  (cd "$in" && sha256sum --quiet -c - <"$check/sums") >&2 || fail "$in: a file does not match its MANIFEST checksum"
fi
if $authenticated; then
  cut -c67- "$check/sums" | LC_ALL=C sort >"$check/listed"
  for f in postgres.dump secrets.tar.gpg; do
    grep -qxF -- "$f" "$check/listed" || fail "$in/MANIFEST.gpg does not list $f: not the manifest of a backup"
  done
  # Only regular files, each of them listed (MANIFEST and MANIFEST.gpg aside).
  [ -z "$(find "$in" -mindepth 1 ! -type f ! -type d -print -quit)" ] || fail "$in holds something that is not a regular file (a link, a device)"
  (cd "$in" && find . -mindepth 1 -type f | sed 's|^\./||' | grep -vxE 'MANIFEST(\.gpg)?' | LC_ALL=C sort) >"$check/present"
  extra=$(comm -13 "$check/listed" "$check/present")
  [ -z "$extra" ] || fail "$in holds files its MANIFEST.gpg does not list: $(printf '%s' "$extra" | tr '\n' ' ')"
  log "backup: authenticated, every file matches MANIFEST.gpg"
fi

# 2. Secrets: decrypted into a directory of their own first (a wrong
#    passphrase leaves nothing behind). Only regular files and directories
#    with plain names are accepted: no link, no device, no "..", no
#    setuid, setgid or sticky bit. They are installed in step 3.
if $encrypted; then
  backup_decrypt "$in/secrets.tar.gpg" >"$check/secrets.tar"
else
  cp -- "$in/secrets.tar" "$check/secrets.tar"
fi
# The configuration (ADR-0155), decrypted aside too: it is never applied
# (the new machine's addresses may differ), only handed to the operator at
# the end. Plain file names only.
config=false
if [ -s "$in/config.tar.gpg" ]; then
  backup_decrypt "$in/config.tar.gpg" >"$check/config.tar"
  names=$(tar -tf "$check/config.tar" 2>/dev/null) || fail "$in: the configuration is not a tar archive"
  ! grep -qvxE '\.?[A-Za-z0-9_][A-Za-z0-9_.-]*' <<<"$names" || fail "$in: the configuration holds an entry that is not a plain file name"
  [ -z "$(tar -tvf "$check/config.tar" | cut -c1 | tr -d -- '-\n')" ] || fail "$in: the configuration holds something that is not a plain file"
  mkdir "$check/config"
  (umask 077 && tar -C "$check/config" --no-same-owner --no-same-permissions -xf "$check/config.tar")
  rm -f "$check/config.tar"
  config=true
fi
unset backup_pass
tar -tf "$check/secrets.tar" >"$check/names" 2>/dev/null || fail "$in: the secrets are not a tar archive"
bad=$(grep -vxE '(\./)?([A-Za-z0-9_.-]+/?)*' "$check/names" || true)
[ -z "$bad" ] || fail "$in: the secrets hold an entry whose name is not a plain path: $(printf '%s' "$bad" | head -3 | tr '\n' ' ')"
! grep -qE '(^|/)\.\.(/|$)' "$check/names" || fail "$in: the secrets hold an entry with '..' in its path"
# First column of the listing: type and mode. "-" or "d" only, and no s or
# t among the permissions.
bad=$(tar -tvf "$check/secrets.tar" | cut -c1-10 | grep -vxE '[-d][rwx-]{9}' || true)
[ -z "$bad" ] || fail "$in: the secrets hold an entry that is not a plain file or directory (a link, a device, a setuid bit)"
# Extracted as who runs the restore, never with the archive's owners nor
# its special bits; the read bits are kept to choose 600 or 644 below.
(umask 022 && tar -C "$check/secrets" --no-same-owner --no-same-permissions -xf "$check/secrets.tar")
rm -f "$check/secrets.tar"
[ -z "$(find "$check/secrets" -mindepth 1 \( ! \( -type f -o -type d \) -o -perm /7000 -o \( -type f -links +1 \) \) -print -quit)" ] ||
  fail "$in: the secrets hold something that is not a plain file or directory"
[ -s "$check/secrets/postgres_password" ] || fail "$in: the backup's secrets hold no postgres_password"
if [ -s "$secrets/postgres_password" ]; then
  install_secrets=false
  for f in postgres_password mfa_seed_key openbao_dev_root_token openbao_unseal_key s3_access_key s3_secret_key; do
    [ -e "$check/secrets/$f" ] || continue
    cmp -s "$check/secrets/$f" "$secrets/$f" || fail "deploy/compose/.secrets/$f differs from the backup's: move .secrets aside to restore the backup's"
  done
  log "secrets: the machine's match the backup's"
else
  install_secrets=true
  # Never over a file that is already there and differs.
  (cd "$check/secrets" && find . -type f) | while IFS= read -r f; do
    [ ! -e "$secrets/$f" ] || cmp -s "$check/secrets/$f" "$secrets/$f" ||
      fail "deploy/compose/.secrets/${f#./} exists and differs from the backup's: move .secrets aside to restore the backup's"
  done
fi

# The roles file is replayed as the PostgreSQL superuser: only what
# pg_dumpall --roles-only --no-role-passwords writes is accepted, one
# statement a line. No psql meta-command, no password, nothing else.
roles=false
if [ -s "$in/postgres-roles.sql" ]; then
  roles=true
  # pg_dumpall of recent PostgreSQL brackets its output with \restrict and
  # \unrestrict and a random token: dropped, psql -X needs neither.
  grep -vE '^\\(un)?restrict [A-Za-z0-9]+$' "$in/postgres-roles.sql" >"$check/roles.sql" || true
  ident='("[^"\\]+"|[A-Za-z_][A-Za-z0-9_$]*)'
  bad=$(grep -vxE -e '' -e '--[^\\]*' \
    -e "SET [a-z_]+ = [A-Za-z0-9_']+;" \
    -e "CREATE ROLE $ident;" \
    -e "ALTER ROLE $ident [^;\\\\]*;" \
    -e "GRANT $ident TO $ident[^;\\\\]*;" "$check/roles.sql" || true)
  [ -z "$bad" ] || fail "$in/postgres-roles.sql holds lines that pg_dumpall --roles-only does not write (first: $(printf '%s' "$bad" | head -1 | cut -c1-80)): refused"
  ! grep -qi 'password' "$check/roles.sql" || fail "$in/postgres-roles.sql sets a password, which a backup never holds: refused"
fi

objects=false; bao=false
[ -s "$in/objects.tar" ] && defined seaweedfs && objects=true
if [ -s "$in/objects.tar" ] && ! $objects; then
  log "WARNING: this backup holds recordings (objects.tar), but this installation has no bundled object storage: they are not restored. To get them back, restore on an installation with the bundled storage, then run bastionos recordings storage s3"
fi
[ -s "$in/openbao.snap" ] && defined openbao && bao=true
psql() { pgx psql -U bastionos -d bastionos -v ON_ERROR_STOP=1 -q "$@"; }
status() { "${compose[@]}" exec -T openbao bao status -format=json 2>/dev/null || true; }

# 3. Secrets: taken from the backup on a machine that has none (otherwise
#    they were compared with the backup's above), before any container
#    starts: PostgreSQL reads .secrets/postgres_password, so the checks
#    below cannot run without them. By now the backup is authenticated
#    and the archive holds only plain files. If a check below then fails,
#    the .secrets this restore created is removed again. Written anew, owned by
#    who runs the restore: files 600, or 644 for those the archive lets
#    everyone read (certificates and AppRole files that the non-root
#    containers read); directories 700 or 755 likewise. Nothing else of
#    the archive's modes is kept.
secrets_created=false; checks_passed=false
on_exit() {
  rm -rf "$check"; backup_gpg_cleanup
  if $secrets_created && ! $checks_passed; then
    rm -rf "$secrets"
    log "nothing restored: the deploy/compose/.secrets this restore had created was removed"
  fi
}
trap on_exit EXIT
if $install_secrets; then
  log "secrets: restored from the backup"
  [ -e "$secrets" ] || secrets_created=true
  mkdir -p "$secrets"
  chmod 700 "$secrets"
  (cd "$check/secrets" && find . -mindepth 1 -type d | LC_ALL=C sort) | while IFS= read -r d; do
    mode=700; [ -z "$(find "$check/secrets/$d" -maxdepth 0 -perm -005)" ] || mode=755
    install -d -m "$mode" -- "$secrets/$d"
  done
  (cd "$check/secrets" && find . -type f) | while IFS= read -r f; do
    mode=600; [ -z "$(find "$check/secrets/$f" -maxdepth 0 -perm -004)" ] || mode=644
    install -m "$mode" -- "$check/secrets/$f" "$secrets/$f"
  done
fi

# 4. Checks, before any data is written: the data must be empty.
if $objects && [ -n "$("${compose[@]}" run --rm --no-deps -T --entrypoint sh seaweedfs -c 'find /data -type f | head -1' 2>/dev/null)" ]; then
  fail "the object storage volume is not empty"
fi
log "PostgreSQL: starting"
"${compose[@]}" up -d --no-deps --wait --wait-timeout 120 postgres >/dev/null
[ "$(psql -tAc "select to_regclass('public.schema_migrations') is not null")" = f ] \
  || fail "PostgreSQL already holds a BastionOS schema"
if $bao; then
  log "OpenBao: starting"
  "${compose[@]}" up -d --no-deps openbao >/dev/null
  for _ in $(seq 60); do status | grep -q '"initialized"' && break; sleep 1; done
  status | grep -q '"initialized": *false' || fail "the bundled OpenBao is already initialized"
fi
checks_passed=true

# 5. Object storage, written while SeaweedFS is stopped.
if $objects; then
  log "object storage: restoring"
  "${compose[@]}" stop seaweedfs >/dev/null 2>&1 || true
  "${compose[@]}" run --rm --no-deps -T --entrypoint tar seaweedfs -C /data -xf - <"$in/objects.tar"
fi

# 6. PostgreSQL: roles, then the dump. The roles the cluster already has
#    (the login role) are not created again; any error stops the restore.
if $roles; then
  psql -X -tAc "select rolname from pg_roles" >"$check/existing"
  awk 'NR == FNR { have[$0] = 1; next }
    /^CREATE ROLE / { r = $0; sub(/^CREATE ROLE /, "", r); sub(/;$/, "", r); gsub(/"/, "", r); if (r in have) next }
    { print }' "$check/existing" "$check/roles.sql" | psql -X
fi
log "PostgreSQL: restoring the dump"
pgx pg_restore -U bastionos -d bastionos --exit-on-error --no-owner <"$in/postgres.dump"
# The premium modules' databases (ADR-0117), before any module starts and
# migrates an empty one. A database that already holds tables is refused:
# it is not empty data.
for f in "$in"/modules/*.dump; do
  [ -s "$f" ] || continue
  db=$(basename "$f" .dump)
  case $db in access_workflow|secrets_autopilot|infrastructure_discovery|compliance_center|operations_ha|security_intelligence) ;;
    *) fail "$in/modules/$db.dump: not a module database" ;;
  esac
  if [ "$(psql -tAc "select 1 from pg_database where datname = '$db'")" = 1 ]; then
    [ "$(pgx psql -U bastionos -d "$db" -tAc \
      "select count(*) from information_schema.tables where table_schema not in ('pg_catalog', 'information_schema')")" = 0 ] ||
      fail "the module database $db already holds tables"
  else
    psql -c "CREATE DATABASE $db"
  fi
  log "PostgreSQL: restoring the module database $db"
  pgx pg_restore -U bastionos -d "$db" --exit-on-error --no-owner <"$f"
done

# 7. OpenBao: a new one is initialized (its root token lives only in this
#    script's memory), then the snapshot replaces its whole state, keyring
#    included; the stack's static key unseals it, the stack's root token is
#    in it again.
if $bao; then
  init=$("${compose[@]}" exec -T openbao bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json)
  BAO_TOKEN=$(printf '%s' "$init" | sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p')
  unset init
  export BAO_TOKEN
  for _ in $(seq 60); do status | grep -q '"sealed": *false' && break; sleep 1; done
  log "OpenBao: restoring the snapshot"
  "${compose[@]}" exec -T -e BAO_TOKEN openbao sh -c \
    'umask 077; f=$(mktemp); cat >"$f"; bao operator raft snapshot restore -force "$f"; rc=$?; rm -f "$f"; exit $rc' \
    <"$in/openbao.snap"
  unset BAO_TOKEN
  for _ in $(seq 60); do status | grep -q '"sealed": *false' && break; sleep 1; done
  status | grep -q '"sealed": *false' || fail "OpenBao is sealed after the restore: is .secrets/openbao_unseal_key the backup's?"
fi

# 8. Everything.
log "starting the stack"
"${compose[@]}" up -d --wait --wait-timeout 300 >/dev/null
log "restored from $in"
if $config; then
  kept="$root/deploy/compose/restored-config-$(date -u +%Y%m%dT%H%M%SZ)"
  (umask 077 && mkdir "$kept" && cp -- "$check/config"/* "$check/config"/.[!.]* "$kept"/ 2>/dev/null || true)
  log "configuration of the backup (not applied): $kept; compare it with deploy/compose/.env, then bastionos apply"
fi
