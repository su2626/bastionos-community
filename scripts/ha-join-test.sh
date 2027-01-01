#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# `bastionos join-finish` on a new machine (deploy/install/bastionos): the
# host holds what ha_publish shares, without the root token of OpenBao nor
# the key of the internal CA (ADR-0150). The directories the control plane
# mounts from the openbao-identities volume must be there when the
# Enterprise archive is fetched. Real Compose files and volume; the
# archive itself, the images and the final apply are stubs. Then `bastionos
# upgrade` on the witness, which has no control plane: the new bundle must
# reach it. The witness receives only its own files: the internal CA, the
# certificate made under its name and OpenBao's unseal key; it must start and
# upgrade with them alone. Needs Docker. CLI names another command file to try.
set -euo pipefail
cd "$(dirname "$0")/.."
t=$(mktemp -d)
project=bos-join-test-$$
cleanup() {
  docker volume rm "${project}_openbao-identities" "${project}_openbao-data" >/dev/null 2>&1 || true
  docker network rm "${project}_default" >/dev/null 2>&1 || true
  rm -rf "$t"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

h=$t/home
mkdir -p "$h/deploy" "$h/scripts"
cp -R deploy/compose deploy/openbao "$h/deploy/"
rm -rf "$h/deploy/compose/.secrets" "$h/deploy/compose/.env"
cp scripts/dev-secrets.sh "$h/scripts/"
cp "${CLI:-deploy/install/bastionos}" "$t/cli"
printf '#!/bin/sh\necho "$1" >"%s/applied"\n' "$t" >"$h/bastionos"
chmod +x "$h/bastionos"

# The first host's files, then what a joining host receives of them.
"$h/scripts/dev-secrets.sh" >/dev/null
mkdir "$h/deploy/compose/.secrets/ha-nodes"
echo w-cert >"$h/deploy/compose/.secrets/ha-nodes/w.pem"
echo w-key >"$h/deploy/compose/.secrets/ha-nodes/w.key"
tar -C "$h/deploy/compose" -cf "$t/witness.tar" .secrets/internal-tls/ca.pem \
  .secrets/ha-nodes/w.pem .secrets/ha-nodes/w.key .secrets/openbao_unseal_key
cat >"$h/deploy/compose/.env" <<ENV
COMPOSE_PROJECT_NAME=$project
BASTION_VERSION=1.6.3
BASTION_EDITION=enterprise
BASTION_TLS_MODE=proxy
BASTION_NODE=b
BASTION_HA_HOSTS=yes
BASTION_HA_JOINED=yes
BASTION_HA_DATABASE_URL=postgres://bastionos@192.0.2.1:5432/bastionos
BASTION_HA_S3_ENDPOINT=http://seaweedfs:8333
ENV
excludes=$(sed -n '/^ha_publish() {/,/^}/p' deploy/install/bastionos | grep -o -- '--exclude=[^ ]*')
[ -n "$excludes" ] || fail "ha_publish names no excluded file"
# shellcheck disable=SC2086 # one option per word
tar -C "$h/deploy/compose" $excludes -cf "$t/shared.tar" .env .secrets
rm -rf "$h/deploy/compose/.secrets" "$h/deploy/compose/.env"
tar -C "$h/deploy/compose" -xf "$t/shared.tar"
[ ! -e "$h/deploy/compose/.secrets/openbao_dev_root_token" ] || fail "the root token of OpenBao was shared"

LANG=C BASTION_HOME="$h" T="$t" bash -c '
  src=$(sed "s/^main \"\$@\"; exit \$?$//" "$T/cli")
  eval "$src"
  need_installed() { :; }
  check_prerequisites() { :; }
  enterprise_load() { :; }
  enterprise_env() { :; }
  # In place of the download: the mount it needs, one directory of the volume.
  enterprise_fetch() {
    docker run --rm --mount "type=volume,source='"$project"'_openbao-identities,target=/i,volume-subpath=controlplane" \
      --user 65532:65532 --entrypoint /bin/ls "$IMAGE" /i
  }
  IMAGE=$(sed -n "s/^ *image: *\(openbao\/openbao:[^ ]*\)$/\1/p" "$BASTION_HOME/deploy/compose/compose.yaml" | head -1)
  cmd_join_finish' >"$t/out" 2>&1 || { cat "$t/out" >&2; fail "join-finish on a new machine"; }
[ "$(cat "$t/applied" 2>/dev/null)" = apply ] || { cat "$t/out" >&2; fail "join-finish did not start the stack"; }
echo "ok: a new machine fetches the archive and starts"

# The witness: its own Compose file, the shared .env of an Enterprise host.
rm -f "$t/applied"
rm -rf "$h/deploy/compose/.secrets"
tar -C "$h/deploy/compose" -xf "$t/witness.tar"
cat >>"$h/deploy/compose/.env" <<ENV
BASTION_NODE=w
BASTION_HA_BUNDLED=yes
BASTION_HA_ADDRESS=192.0.2.3
BASTION_HA_NODES=a=192.0.2.1,b=192.0.2.2,w=192.0.2.3
BASTION_HA_WITNESS=w=192.0.2.3
BASTION_HA_FIRST=a
BASTION_HA_ETCD_JOIN=https://192.0.2.1:2379
BASTION_HA_OPENBAO_PEERS=192.0.2.1,192.0.2.2,192.0.2.3
BASTION_REGISTRY=registry.invalid/bastionos
COMPOSE_FILE=compose.ha-witness.yaml
ENV
[ -z "${WITNESS_EDITION:-}" ] || sed -i "s/^BASTION_EDITION=.*/BASTION_EDITION=$WITNESS_EDITION/" "$h/deploy/compose/.env"
LANG=C BASTION_HOME="$h" T="$t" bash -c '
  src=$(sed "s/^main \"\$@\"; exit \$?$//" "$T/cli")
  eval "$src"
  need_installed() { :; }
  check_prerequisites() { :; }
  pull_images() { :; }
  ha_firewall_auto() { :; }
  link_command() { :; }
  ntp_units() { :; }
  compose_loud() { compose config -q && echo "$*" >"$T/applied"; }
  cmd_join_finish' >"$t/out" 2>&1 || { cat "$t/out" >&2; fail "join-finish on a new witness"; }
grep -q "^up " "$t/applied" 2>/dev/null || { cat "$t/out" >&2; fail "join-finish did not start the witness"; }
[ "$(cat "$h/deploy/compose/.secrets/ha-node.key")" = w-key ] || fail "the witness does not use its own certificate"
rm -f "$t/applied"
echo "ok: a new witness starts with its own files only"

echo old >"$h/deploy/compose/openbao/ha.sh"
LANG=C BASTION_HOME="$h" T="$t" SRC="$PWD" bash -c '
  src=$(sed "s/^main \"\$@\"; exit \$?$//" "$T/cli")
  eval "$src"
  need_installed() { :; }
  check_prerequisites() { :; }
  # In place of the installer image: this tree.
  fetch_bundle() {
    mkdir -p "$3/deploy" "$3/scripts"
    cp -R "$SRC/deploy/compose" "$SRC/deploy/openbao" "$3/deploy/"
    rm -rf "$3/deploy/compose/.secrets" "$3/deploy/compose/.env"
    cp "$SRC/scripts/dev-secrets.sh" "$3/scripts/"
    cp "$BASTION_HOME/bastionos" "$3/bastionos"
  }
  cmd_upgrade 1.6.4 ${UPGRADE_OPTIONS:-}' >"$t/out" 2>&1 || { cat "$t/out" >&2; fail "upgrade on the witness"; }
[ "$(cat "$t/applied" 2>/dev/null)" = apply ] || { cat "$t/out" >&2; fail "the witness did not start its new version"; }
cmp -s deploy/compose/openbao/ha.sh "$h/deploy/compose/openbao/ha.sh" || fail "the witness kept the old ha.sh"
grep -q "^BASTION_VERSION=1.6.4$" "$h/deploy/compose/.env" || fail "the witness kept its version"
echo "ok: the witness takes a new version"
