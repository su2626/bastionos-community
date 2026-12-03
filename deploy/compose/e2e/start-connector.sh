#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Starts the e2e site connector with the token read on standard input
# (scripts/ssh-e2e.sh exports E2E_CONNECTOR_DIR and the targets' account).
# The token is written to a file the container mounts: never on a command
# line, never in the environment.
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
: "${E2E_CONNECTOR_DIR:?set by scripts/ssh-e2e.sh}"
umask 022
cat > "$E2E_CONNECTOR_DIR/token"
docker compose -f "$root/deploy/compose/compose.yaml" -f "$root/deploy/compose/compose.ssh-e2e.yaml" --profile connector \
  up -d --no-build --no-deps --force-recreate site-connector >/dev/null
