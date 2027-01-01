#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Three machines with the operator's OpenBao (ADR-0146, amended): what
# Compose would run on a full host and on the witness. No bundled OpenBao
# on either, the services keep the operator's address and CA, and the
# witness answers the health probe in OpenBao's place. Renders the real
# Compose files; starts nothing. Needs Docker Compose and jq.
set -euo pipefail
cd "$(dirname "$0")/.."
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

cp -R deploy/compose "$t/compose"
rm -rf "$t/compose/.secrets" "$t/compose/.env"
mkdir -p "$t/scripts"
cp scripts/dev-secrets.sh "$t/scripts/"
(cd "$t" && ./scripts/dev-secrets.sh >/dev/null)
cat >"$t/compose/.env" <<ENV
COMPOSE_PROJECT_NAME=bos-ha-ext-test
BASTION_VERSION=1.6.6
BASTION_REGISTRY=registry.invalid/bastionos
BASTION_PUBLIC_HOST=bastion.example
BASTION_INSTALL_OPENBAO=external
BASTION_OPENBAO_ADDR=https://openbao.example:8200
BASTION_NODE=a
BASTION_HA_HOSTS=yes
BASTION_HA_BUNDLED=yes
BASTION_HA_ADDRESS=192.0.2.1
BASTION_HA_NODES=a=192.0.2.1,b=192.0.2.2,w=192.0.2.3
BASTION_HA_FULL_ADDRESSES=192.0.2.1,192.0.2.2
BASTION_HA_WITNESS=w=192.0.2.3
BASTION_HA_ETCD_JOIN=
BASTION_HA_OPENBAO_PEERS=192.0.2.1,192.0.2.2,192.0.2.3
BASTION_HA_ETCD_HOSTS=192.0.2.1:2379,192.0.2.2:2379,192.0.2.3:2379
BASTION_HA_STORAGE_PEER=192.0.2.2
BASTION_HA_S3_ENDPOINT=http://seaweedfs:8333
BASTION_HA_DATABASE_URL=postgres://bastionos@192.0.2.1:5432,192.0.2.2:5432/bastionos
BASTION_HA_DATABASE_PARAMS=
BASTION_HA_DATABASE_BASE=
ENV

full="compose.yaml:compose.external-openbao.yaml:compose.ha-hosts.yaml:compose.ha-bundled.yaml:compose.ha-bundled-external-openbao.yaml"
(cd "$t/compose" && COMPOSE_FILE=$full docker compose config --format json) >"$t/full.json" 2>"$t/err" ||
  { cat "$t/err" >&2; fail "the full host's Compose files do not render"; }
for s in openbao openbao-bootstrap; do
  jq -e --arg s "$s" '.services | has($s) | not' "$t/full.json" >/dev/null || fail "a full host would still run $s"
done
for s in controlplane ssh-gateway db-gateway audit-retention; do
  [ "$(jq -r --arg s "$s" '.services[$s].environment.BASTION_OPENBAO_ADDR' "$t/full.json")" = https://openbao.example:8200 ] ||
    fail "$s does not use the operator's OpenBao"
  [ "$(jq -r --arg s "$s" '.services[$s].environment.BASTION_OPENBAO_CA_FILE' "$t/full.json")" = /run/secrets/openbao_ca ] ||
    fail "$s does not verify the operator's OpenBao with its CA"
done
jq -e '.services.controlplane.depends_on | has("openbao") or has("openbao-bootstrap") | not' "$t/full.json" >/dev/null ||
  fail "the control plane still waits for a bundled OpenBao"
[ "$(jq -r '.services.controlplane.environment.BASTION_OPENBAO_NODES // ""' "$t/full.json")" = "" ] ||
  fail "a full freeze would seal the BastionOS hosts instead of the operator's nodes"
echo "ok: a full host runs no OpenBao and keeps the operator's"

sed -i 's/^BASTION_NODE=.*/BASTION_NODE=w/; s/^BASTION_HA_ADDRESS=.*/BASTION_HA_ADDRESS=192.0.2.3/; s#^BASTION_HA_ETCD_JOIN=.*#BASTION_HA_ETCD_JOIN=https://192.0.2.1:2379#' "$t/compose/.env"
(cd "$t/compose" && COMPOSE_FILE=compose.ha-witness.yaml:compose.ha-witness-external-openbao.yaml docker compose config --format json) >"$t/w.json" 2>"$t/err" ||
  { cat "$t/err" >&2; fail "the witness's Compose files do not render"; }
[ "$(jq -r '.services | keys | join(",")' "$t/w.json")" = etcd,health ] ||
  fail "the witness would run: $(jq -r '.services | keys | join(",")' "$t/w.json")"
echo "ok: the witness runs etcd and the health service"


python3 -m py_compile build/docker/ha-node/witness-health.py || fail "the witness's health service does not compile"
echo "ok: the health service compiles"
