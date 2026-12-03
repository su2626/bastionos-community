#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Starts the e2e access relay with the relay entry's public key, read from
# the entry's log as an administrator would, and prints the fingerprint of
# the relay's key from the relay's log (scripts/ssh-e2e.sh).
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
compose=(docker compose -f "$root/deploy/compose/compose.yaml" -f "$root/deploy/compose/compose.enterprise.yaml" -f "$root/deploy/compose/compose.relay.yaml"
  -f "$root/deploy/compose/compose.ssh-e2e.yaml")

field() { # field <service> <name> <prefix>: the value of a log field, empty while not logged yet
  { "${compose[@]}" logs --no-color "$1" 2>/dev/null || true; } | { grep -o "\"$2\":\"$3[^\"]*\"" || true; } | tail -1 | cut -d'"' -f4
}
key=""
for _ in $(seq 30); do
  key=$(field relay-entry key "ssh-ed25519 ")
  [ -n "$key" ] && break
  sleep 1
done
[ -n "$key" ] || { echo "the relay entry printed no key" >&2; exit 1; }
E2E_RELAY_CENTRAL_KEYS="$key" "${compose[@]}" --profile relay up -d --no-build --no-deps --force-recreate access-relay >/dev/null
for _ in $(seq 30); do
  fp=$(field access-relay host_key "SHA256:")
  [ -n "$fp" ] && { echo "$fp"; exit 0; }
  sleep 1
done
echo "the relay printed no host key" >&2
exit 1
