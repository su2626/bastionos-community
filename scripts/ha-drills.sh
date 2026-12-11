#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Failure drills (ADR-0039, ADR-0048, ADR-0049, ADR-0051, ADR-0055, ADR-0057) on a
# Compose stack with two control planes, two SSH gateways and two database gateways, against a
# real OpenSSH server and a real PostgreSQL server. Several replicas are
# the Enterprise build's (ADR-0114): the stack runs the Enterprise images
# of the control plane and the gateways under the names of the core's
# (bastionos/<component>:dev, built by bastionos-premium); with the
# Community images the second instances wait, then fail.
#
#   ./scripts/dev-secrets.sh
#   docker compose -f deploy/compose/compose.yaml \
#     -f deploy/compose/compose.ha.yaml up -d --wait
#   ./scripts/ha-drills.sh
#
# Each drill kills or stops one component (a control plane, an SSH
# gateway, a database gateway, PostgreSQL, NATS, object storage, OpenBao)
# while sessions are open, measures what users see, and starts it again;
# then the whole stack is killed at once and started again, as a restart
# of the machine does; the last one backs the stack up, removes every
# container and volume of it, and restores the backup (ADR-0055). The
# measures are printed with the prefix
# "measured:". Lost connections are ended after 2 minutes here instead of
# 16, and the gateways' control-plane loss limit is 1 minute instead of
# 15: the services are recreated with these settings first, and again
# with the defaults at the end. It takes about ten minutes.
#
# BASTION_DRILLS selects drills by name (a Go test pattern), for example
#   BASTION_DRILLS='NATS|object_storage|OpenBao' ./scripts/ha-drills.sh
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
  "${compose[@]}" unpause openbao >/dev/null 2>&1 || true
  # Every component back, with the default delay.
  env -u BASTION_CONNECTION_LOST_AFTER -u BASTION_SSH_CONTROLPLANE_LOSS_LIMIT "${compose[@]}" up -d --no-build --wait --wait-timeout 180 \
    postgres nats seaweedfs controlplane controlplane-2 ssh-gateway ssh-gateway-2 guacd guacd-2 db-gateway db-gateway-2 web \
    >/dev/null 2>&1 || true
}
trap cleanup EXIT

export BASTION_CONNECTION_LOST_AFTER=2m
# The gateways end a session whose heartbeats go unanswered after 1 minute
# instead of 15, one less than the delay above, as by default.
export BASTION_SSH_CONTROLPLANE_LOSS_LIMIT=1m
# guacd and guacd-2 are named: each lives in its gateway's network namespace
# (network_mode: service:...), so a gateway recreated here (its settings
# changed) must take its guacd along, or guacd-2 keeps the namespace of a
# container that is gone and cannot start again.
"${compose[@]}" up -d --no-build --wait --wait-timeout 180 controlplane controlplane-2 ssh-gateway ssh-gateway-2 \
  guacd guacd-2 db-gateway db-gateway-2 web ssh-target pg-target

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

# Enterprise functions need a license (ADR-0098). A stack built with
# BASTION_GO_TAGS=devlicense gives the development license (ADR-0081),
# which the drills import; a release stack is Community.
if lic=$(docker compose -f "$root/deploy/compose/compose.yaml" exec -T controlplane service license dev 2>/dev/null); then
  export BASTION_E2E_LICENSE="$lic"
fi
cd "$root/services/ssh-gateway"
go test -count=1 -v -timeout 30m -run "TestFailureDrills${BASTION_DRILLS:+/($BASTION_DRILLS)}" ./e2e/
