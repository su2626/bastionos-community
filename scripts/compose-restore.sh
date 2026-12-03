#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Restore of a Compose stack from a backup of scripts/compose-backup.sh
# (ADR-0055; docs/deployment/BACKUP-RESTORE.md), into an environment whose
# data is empty: a new machine, or after the data volumes were removed.
#
#   ./scripts/compose-restore.sh <backup directory>
#
# It never deletes anything. It refuses to run when PostgreSQL already holds
# a BastionOS schema, when the bundled OpenBao is already initialized, or
# when deploy/compose/.secrets differs from the backup's: removing the old
# data first is a decision left to the operator.
#
# Order: secrets (if the machine has none), checks that the data is empty,
# object storage, PostgreSQL (roles, then the dump), OpenBao (initialized, then the snapshot restored
# over it), then the whole stack; openbao-bootstrap hands new AppRole
# secret IDs to the services, migrations find the schema up to date.
#
# BASTION_COMPOSE overrides the Compose command, as for compose-backup.sh.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
read -r -a compose <<<"${BASTION_COMPOSE:-docker compose -f $root/deploy/compose/compose.yaml}"
compose+=(--progress quiet)
secrets="$root/deploy/compose/.secrets"
in=${1:?usage: compose-restore.sh <backup directory>}

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
fail() { printf 'restore: %s\n' "$*" >&2; exit 1; }
defined() { "${compose[@]}" config --services | grep -x "$1" >/dev/null; }
# shellcheck source=scripts/backup-passphrase.sh
. "$root/scripts/backup-passphrase.sh"

[ -s "$in/postgres.dump" ] || fail "$in: postgres.dump missing"
# secrets.tar.gpg, encrypted with the backup's passphrase; secrets.tar in
# backups taken before the secrets were encrypted.
if [ -s "$in/secrets.tar.gpg" ]; then
  encrypted=true
elif [ -s "$in/secrets.tar" ]; then
  encrypted=false
else
  fail "$in: secrets.tar.gpg missing"
fi
if [ -f "$in/MANIFEST" ]; then
  (cd "$in" && sed -n '/^[0-9a-f]\{64\}  /p' MANIFEST | sha256sum --quiet -c -) || fail "$in: a file does not match its MANIFEST checksum"
fi

# 1. Secrets: taken from the backup on a machine that has none; otherwise
#    they must be the backup's (another unseal or MFA key opens nothing).
#    Decrypted into a directory of their own first: a wrong passphrase
#    leaves nothing behind.
umask 077
check=$(mktemp -d)
trap 'rm -rf "$check"; backup_gpg_cleanup' EXIT
if $encrypted; then
  backup_gpg_setup
  backup_passphrase once
  backup_decrypt "$in/secrets.tar.gpg" | tar -C "$check" -xf - || fail "$in/secrets.tar.gpg: not the secrets of a backup"
  unset backup_pass
else
  log "secrets: secrets.tar is not encrypted (a backup taken before encryption)"
  tar -C "$check" -xf "$in/secrets.tar"
fi
[ -s "$check/postgres_password" ] || fail "$in: the backup's secrets hold no postgres_password"
if [ ! -s "$secrets/postgres_password" ]; then
  log "secrets: restored from the backup"
  mkdir -p "$secrets"
  cp -a "$check/." "$secrets/"
else
  for f in postgres_password mfa_seed_key openbao_dev_root_token openbao_unseal_key s3_access_key s3_secret_key; do
    [ -e "$check/$f" ] || continue
    cmp -s "$check/$f" "$secrets/$f" || fail "deploy/compose/.secrets/$f differs from the backup's: move .secrets aside to restore the backup's"
  done
  log "secrets: the machine's match the backup's"
fi

objects=false; bao=false
[ -s "$in/objects.tar" ] && defined seaweedfs && objects=true
[ -s "$in/openbao.snap" ] && defined openbao && bao=true
psql() { "${compose[@]}" exec -T postgres psql -U bastionos -d bastionos -v ON_ERROR_STOP=1 -q "$@"; }
status() { "${compose[@]}" exec -T openbao bao status -format=json 2>/dev/null || true; }

# 2. Checks, before anything is written: the data must be empty.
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

# 3. Object storage, written while SeaweedFS is stopped.
if $objects; then
  log "object storage: restoring"
  "${compose[@]}" stop seaweedfs >/dev/null 2>&1 || true
  "${compose[@]}" run --rm --no-deps -T --entrypoint tar seaweedfs -C /data -xf - <"$in/objects.tar"
fi

# 4. PostgreSQL: roles, then the dump.
if [ -s "$in/postgres-roles.sql" ]; then
  # Existing roles (the login role) only report that they exist.
  "${compose[@]}" exec -T postgres psql -U bastionos -d bastionos -q <"$in/postgres-roles.sql" 2>&1 \
    | grep -v 'already exists' >&2 || true
fi
log "PostgreSQL: restoring the dump"
"${compose[@]}" exec -T postgres pg_restore -U bastionos -d bastionos --exit-on-error --no-owner <"$in/postgres.dump"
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
    [ "$("${compose[@]}" exec -T postgres psql -U bastionos -d "$db" -tAc \
      "select count(*) from information_schema.tables where table_schema not in ('pg_catalog', 'information_schema')")" = 0 ] ||
      fail "the module database $db already holds tables"
  else
    psql -c "CREATE DATABASE $db"
  fi
  log "PostgreSQL: restoring the module database $db"
  "${compose[@]}" exec -T postgres pg_restore -U bastionos -d "$db" --exit-on-error --no-owner <"$f"
done

# 5. OpenBao: a new one is initialized (its root token lives only in this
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

# 6. Everything.
log "starting the stack"
"${compose[@]}" up -d --wait --wait-timeout 300 >/dev/null
log "restored from $in"
