#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Lab of the SSH certificates (ADR-0120), on a Compose stack that is
# already up:
#
#   ./scripts/dev-secrets.sh
#   docker compose -f deploy/compose/compose.yaml up -d --build --wait
#   ./scripts/ssh-cert-lab.sh
#
# Starts Linux servers of several distributions
# (deploy/compose/compose.ssh-cert-lab.yaml) that trust nothing, has the
# organization's authority created, runs the setup script BastionOS serves
# on them, then connects through the gateway with certificates only
# (services/ssh-gateway/e2e, TestSSHCertificatesThroughTheGateway): a
# server never prepared, a targeted freeze, the full freeze and a sealed
# OpenBao each refuse. The servers are removed at the end, unless
# BASTION_CERT_LAB_KEEP=1 (to try them by hand); the records stay in the
# stack, like any history.
#
# BASTION_CERT_LAB_TARGETS chooses the distributions (default: all of
# cert-debian cert-ubuntu cert-rocky cert-alpine).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
compose=(docker compose -f "$root/deploy/compose/compose.yaml" -f "$root/deploy/compose/compose.ssh-cert-lab.yaml")
read -r -a targets <<< "${BASTION_CERT_LAB_TARGETS:-cert-debian cert-ubuntu cert-rocky cert-alpine}"

cleanup() {
  [ "${BASTION_CERT_LAB_KEEP:-}" = 1 ] || "${compose[@]}" rm -sfv "${targets[@]}" cert-unprepared >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Each target installs its OpenSSH server at start: allow some time.
"${compose[@]}" up -d --force-recreate --wait --wait-timeout 600 "${targets[@]}" cert-unprepared

list=()
for t in "${targets[@]}"; do list+=("$t=$t:22"); done
BASTION_E2E_CERT_TARGETS=$(IFS=,; printf '%s' "${list[*]}")
export BASTION_E2E_CERT_TARGETS
export BASTION_E2E_CERT_UNPREPARED="cert-unprepared=cert-unprepared:22"
c="docker compose -f $root/deploy/compose/compose.yaml -f $root/deploy/compose/compose.ssh-cert-lab.yaml"
# Runs a command as root on a target (the test appends the service and
# sh, the script on standard input, as `curl … | sudo sh` does).
export BASTION_E2E_CERT_SHELL="$c exec -T"
export BASTION_E2E_PANIC_CMD="$c exec -T controlplane service admin panic"
# The lab's OpenBao is unsealed by its static key at each start.
export BASTION_E2E_SEAL_CMD="$c run --rm --no-deps -T --entrypoint sh openbao-bootstrap -c 'BAO_ADDR=http://openbao:8200 BAO_TOKEN=\$(cat /run/secrets/openbao_dev_root_token) bao operator seal'"
export BASTION_E2E_UNSEAL_CMD="$c restart openbao && $c up -d --no-build --wait --wait-timeout 120 openbao"

export BASTION_E2E_API="http://127.0.0.1:${BASTION_API_PORT:-8080}"
export BASTION_E2E_SSH="127.0.0.1:${BASTION_SSH_PORT:-2222}"
# The variables of the gateway's test that this one does not use.
export BASTION_E2E_TARGET="cert-unprepared:22" E2E_TARGET_USER=root E2E_TARGET_PASSWORD=unused
export BASTION_E2E_ADMIN_CMD="docker compose -f $root/deploy/compose/compose.yaml exec -T controlplane service admin set-password"

cd "$root/services/ssh-gateway"
go test -count=1 -v -run 'TestSSHCertificatesThroughTheGateway' ./e2e/

# What sshd of each server logged: the user and the connection (key ID).
for t in "${targets[@]}"; do
  printf '%s: ' "$t"
  "${compose[@]}" logs --no-log-prefix "$t" 2>/dev/null | grep -m1 'ED25519-CERT' || echo "no certificate sign-in logged"
done
