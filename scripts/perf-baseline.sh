#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Performance baseline (P3, docs/quality/PERFORMANCE-BASELINE.md) on a
# Compose stack with two control planes, two SSH gateways and two
# database gateways, against a real OpenSSH server and a real PostgreSQL
# server:
#
#   ./scripts/dev-secrets.sh
#   docker compose -f deploy/compose/compose.yaml \
#     -f deploy/compose/compose.ha.yaml up -d --build --wait
#   ./scripts/perf-baseline.sh
#
# It creates an administrator, an organization and BASTION_PERF_SESSIONS
# members (40), then measures sign-ins, sessions typing at once, output
# throughput, database statements and API reads. The measures are printed
# with the prefix "measured:". It takes about five minutes; the records
# stay in the stack, like any history.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
compose=(docker compose -f "$root/deploy/compose/compose.yaml" -f "$root/deploy/compose/compose.ha.yaml"
  -f "$root/deploy/compose/compose.ssh-e2e.yaml")

export E2E_TARGET_USER=deploy
E2E_TARGET_PASSWORD=$(openssl rand -hex 24)
E2E_PG_PASSWORD=$(openssl rand -hex 24)
export E2E_TARGET_PASSWORD E2E_PG_PASSWORD

cleanup() {
  "${compose[@]}" rm -sf ssh-target pg-target >/dev/null 2>&1 || true
}
trap cleanup EXIT

"${compose[@]}" up -d --no-build --wait --wait-timeout 180 ssh-target pg-target

export BASTION_E2E_PERF=1
export BASTION_E2E_API="http://127.0.0.1:${BASTION_API_PORT:-8080}"
export BASTION_E2E_SSH="127.0.0.1:${BASTION_SSH_PORT:-2222}"
export BASTION_E2E_SSH2="127.0.0.1:${BASTION_SSH2_PORT:-2223}"
export BASTION_E2E_WEB="http://127.0.0.1:${BASTION_WEB_PORT:-8081}"
export BASTION_E2E_TARGET="ssh-target:2222"
export BASTION_E2E_PG="127.0.0.1:${BASTION_PG_PORT:-15432}"
export BASTION_E2E_PG2="127.0.0.1:${BASTION_PG2_PORT:-15433}"
export BASTION_E2E_PG_TARGET="pg-target:5432"
export BASTION_E2E_ADMIN_CMD="${compose[*]} exec -T controlplane service admin set-password"
export BASTION_E2E_COMPOSE="${compose[*]}"

cd "$root/services/ssh-gateway"
go test -count=1 -v -timeout 20m -run TestPerformanceBaseline ./e2e/
