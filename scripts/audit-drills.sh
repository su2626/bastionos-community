#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Audit drills (ADR-0097) on the single-node Compose stack, against a real
# OpenSSH server, a real PostgreSQL server and a Grafana Loki receiving the
# audit export:
#
#   ./scripts/dev-secrets.sh
#   docker compose -f deploy/compose/compose.yaml up -d --build --wait
#   ./scripts/audit-drills.sh
#
# Each container of the stack is stopped in turn while a user signs in,
# types commands, sends and removes files over SFTP, runs SQL statements
# and changes the inventory. Once the container is back, every action
# that took effect on a target must have its audit event, and no chain may
# read as broken: an action may be refused (fail closed), never done
# without a trace. Outcomes are printed with the prefix "measured:". It
# takes about fifteen minutes. The control plane is recreated with
# checkpoints every 10 s and plain HTTP allowed to the test Loki, and
# again with the defaults at the end.
#
# BASTION_DRILLS selects drills by name (a Go test pattern), for example
#   BASTION_DRILLS="(OpenBao|Loki)" ./scripts/audit-drills.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
compose=(docker compose -f "$root/deploy/compose/compose.yaml" -f "$root/deploy/compose/compose.ssh-e2e.yaml"
  -f "$root/deploy/compose/compose.audit-drills.yaml")

export E2E_TARGET_USER=deploy
E2E_TARGET_PASSWORD=$(openssl rand -hex 24)
E2E_PG_PASSWORD=$(openssl rand -hex 24)
export E2E_TARGET_PASSWORD E2E_PG_PASSWORD

cleanup() {
  "${compose[@]}" rm -sf ssh-target pg-target loki >/dev/null 2>&1 || true
  docker compose -f "$root/deploy/compose/compose.yaml" up -d --no-build --wait --wait-timeout 240 >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Every service of the stack, so that each runs its current image and
# settings before a drill stops it.
"${compose[@]}" up -d --no-build --wait --wait-timeout 240 postgres valkey nats openbao seaweedfs controlplane \
  audit-retention recording-retention ssh-gateway guacd db-gateway web ssh-target pg-target loki

export BASTION_E2E_AUDIT_DRILLS=1
export BASTION_E2E_COMPOSE="${compose[*]}"
export BASTION_E2E_API="http://127.0.0.1:${BASTION_API_PORT:-8080}"
export BASTION_E2E_SSH="127.0.0.1:${BASTION_SSH_PORT:-2222}"
export BASTION_E2E_WEB="http://127.0.0.1:${BASTION_WEB_PORT:-8081}"
export BASTION_E2E_TARGET="ssh-target:2222"
export BASTION_E2E_PG="127.0.0.1:${BASTION_PG_PORT:-15432}"
export BASTION_E2E_PG_TARGET="pg-target:5432"
export BASTION_E2E_LOKI="http://127.0.0.1:${BASTION_LOKI_PORT:-3100}"
for i in $(seq 60); do
  curl -fsS -o /dev/null --noproxy '*' "$BASTION_E2E_LOKI/ready" 2>/dev/null && break
  [ "$i" -lt 60 ] || { echo "Loki is not ready after two minutes" >&2; exit 1; }
  sleep 2
done
export BASTION_E2E_ADMIN_CMD="${compose[*]} exec -T controlplane service admin set-password"

# Enterprise functions need a license (ADR-0098). A stack built with
# BASTION_GO_TAGS=devlicense gives the development license (ADR-0081),
# which the drills import; a release stack is Community.
if lic=$(docker compose -f "$root/deploy/compose/compose.yaml" exec -T controlplane service license dev 2>/dev/null); then
  export BASTION_E2E_LICENSE="$lic"
fi
cd "$root/services/ssh-gateway"
go test -count=1 -v -timeout 60m -run "TestAuditDrills/${BASTION_DRILLS:-}" ./e2e/
