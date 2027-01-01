#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# End-to-end test of the SSH gateway (EP-SSH-01) against a real OpenSSH
# server, on a Compose stack that is already up:
#
#   ./scripts/dev-secrets.sh
#   docker compose -f deploy/compose/compose.yaml up -d --build --wait
#   ./scripts/ssh-e2e.sh
#
# It starts `ssh-target` (deploy/compose/compose.ssh-e2e.yaml) with a
# random password, creates a temporary administrator, organization,
# asset, account and policy through the API and the break-glass command,
# then connects through the gateway (services/ssh-gateway/e2e). The target
# is removed at the end; the records stay in the stack, like any history.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
compose=(docker compose -f "$root/deploy/compose/compose.yaml" -f "$root/deploy/compose/compose.ssh-e2e.yaml")
# Site connectors and access relays are the Enterprise build's (ADR-0111):
# with BASTION_E2E_ENTERPRISE_BUILD=1 the stack runs the Enterprise images
# (BASTION_ENTERPRISE_*_IMAGE) and the test goes through them; otherwise it
# checks that the Community build refuses them.
enterprise=${BASTION_E2E_ENTERPRISE_BUILD:-}
if [ "$enterprise" = 1 ]; then
  compose+=(-f "$root/deploy/compose/compose.enterprise.yaml" -f "$root/deploy/compose/compose.relay.yaml")
fi

export E2E_TARGET_USER=deploy
E2E_TARGET_PASSWORD=$(openssl rand -hex 24)
E2E_PG_PASSWORD=$(openssl rand -hex 24)
export E2E_TARGET_PASSWORD E2E_PG_PASSWORD

# The token of the connector the test creates goes through this directory,
# which the site-connector container mounts.
E2E_CONNECTOR_DIR=$(mktemp -d)
chmod 755 "$E2E_CONNECTOR_DIR"
export E2E_CONNECTOR_DIR

# The key key-target starts with (ADR-0085), made by the target's own
# ssh-keygen: its public key first, then the private key.
keypair=$("${compose[@]}" run --rm --no-deps -T --entrypoint sh key-target -c \
  'ssh-keygen -q -t ed25519 -N "" -C e2e -f /tmp/k >/dev/null && cat /tmp/k.pub /tmp/k')
E2E_KEY_TARGET_PUBLIC_KEY=$(printf '%s\n' "$keypair" | head -n 1)
BASTION_E2E_KEY_TARGET_KEY=$(printf '%s\n' "$keypair" | tail -n +2)
export E2E_KEY_TARGET_PUBLIC_KEY BASTION_E2E_KEY_TARGET_KEY

cleanup() {
  local enterprise_services=()
  [ "$enterprise" != 1 ] || enterprise_services=(site-connector access-relay relay-entry)
  "${compose[@]}" --profile connector --profile relay rm -sfv ssh-target rotation-target key-target pg-target jump-host zone-target site-target \
    "${enterprise_services[@]}" >/dev/null 2>&1 || true
  rm -f "$E2E_CONNECTOR_DIR/token"
  rmdir "$E2E_CONNECTOR_DIR" 2>/dev/null || true
  if [ -n "${BASTION_E2E_CONTROLPLANE_IMAGE:-}" ]; then
    "${release[@]}" up -d --no-build --no-deps --wait --wait-timeout 120 controlplane >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# Enterprise functions (relays, supervision, more organizations) need a
# license (ADR-0098). With BASTION_E2E_CONTROLPLANE_IMAGE, an image built
# with -tags devlicense, the control plane is swapped for it and the test
# imports the development license; the release image comes back at the end.
# Every later command takes the override: one without it would see the
# control plane's image change and bring the release image back.
release=("${compose[@]}")
if [ -n "${BASTION_E2E_CONTROLPLANE_IMAGE:-}" ]; then
  compose+=(-f "$root/deploy/compose/compose.e2e-devlicense.yaml")
  "${compose[@]}" up -d --no-build --no-deps --wait --wait-timeout 120 controlplane
  BASTION_E2E_LICENSE=$("${compose[@]}" exec -T controlplane service license dev)
  export BASTION_E2E_LICENSE
fi

# Recreated with fresh anonymous volumes: targets left by a run that was
# stopped before its cleanup keep their data otherwise (pg-target would
# keep the password of that run).
"${compose[@]}" up -d --force-recreate --renew-anon-volumes --wait --wait-timeout 120 ssh-target rotation-target key-target pg-target jump-host zone-target site-target
# The relay entry (ADR-0043); the test starts the relay itself.
if [ "$enterprise" = 1 ]; then
  "${compose[@]}" up -d --no-build --wait --wait-timeout 120 relay-entry
fi

export BASTION_E2E_API="http://127.0.0.1:${BASTION_API_PORT:-8080}"
export BASTION_E2E_SSH="127.0.0.1:${BASTION_SSH_PORT:-2222}"
export BASTION_E2E_WEB="http://127.0.0.1:${BASTION_WEB_PORT:-8081}"
export BASTION_E2E_TARGET="ssh-target:2222"
# A target whose password is rotated (ADR-0070).
export BASTION_E2E_ROTATION_TARGET="rotation-target:2222"
# A target whose SSH key is rotated (ADR-0085).
export BASTION_E2E_KEY_TARGET="key-target:2222"
# A zone (ADR-0040): zone-target is reached through jump-host only.
export BASTION_E2E_JUMP="jump-host:2222"
export BASTION_E2E_ZONE_TARGET="zone-target:2222"
# A site connector (ADR-0042): site-target is reached through the link
# site-connector opens. The command reads the connector's token on standard
# input and starts the connector with it.
export BASTION_E2E_SITE_TARGET="site-target:2222"
export BASTION_E2E_CONNECTOR_CMD="$root/deploy/compose/e2e/start-connector.sh"
# An access relay (ADR-0043): started with the entry's key, declared at
# its link address, then reached as users reach it.
export BASTION_E2E_RELAY_CMD="$root/deploy/compose/e2e/start-relay.sh"
export BASTION_E2E_RELAY_LINK="access-relay:7443"
export BASTION_E2E_RELAY_SSH="127.0.0.1:${BASTION_RELAY_SSH_PORT:-2224}"
export BASTION_E2E_RELAY_WEB="127.0.0.1:${BASTION_RELAY_WEB_PORT:-8445}"
export BASTION_E2E_PG="127.0.0.1:${BASTION_PG_PORT:-15432}"
export BASTION_E2E_PG_TARGET="pg-target:5432"
# Reads the password on standard input; the test appends --username and --org.
export BASTION_E2E_ADMIN_CMD="docker compose -f $root/deploy/compose/compose.yaml exec -T controlplane service admin set-password"

cd "$root/services/ssh-gateway"
# BASTION_E2E_RUN: another selection of tests (scripts/lab-recording-search.sh).
go test -count=1 -v -run "${BASTION_E2E_RUN:-TestSSHThroughTheGateway|TestSSHKeyAndMenu|TestPostgreSQLThroughTheGateway}" ./e2e/
