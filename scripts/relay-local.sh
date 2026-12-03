#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Starts an access relay on this computer to try it (ADR-0043), with the
# relay entry of the running stack (deploy/compose/compose.relay.yaml and
# compose.relay-local.yaml), then prints what to declare in the console.
# Development only, on an Enterprise stack (ADR-0111): the entry and the
# relay are images of the Enterprise archive.
#
# Neither the control plane nor the rest of the stack is recreated (only
# the entry and the relay are started). If the demonstration identity
# provider is set up (scripts/demo-sso.sh), the relay's callback address
# is added to it, so that single sign-on can be tried through the relay.
#
#   scripts/relay-local.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
compose="$root/deploy/compose"
c=(docker compose -f "$compose/compose.yaml" -f "$compose/compose.enterprise.yaml" -f "$compose/compose.relay.yaml" -f "$compose/compose.relay-local.yaml")
web="${BASTION_RELAY_WEB_PORT:-8445}"
ssh="${BASTION_RELAY_SSH_PORT:-2224}"
public="localhost:$web"

# field <service> <name> <prefix>: the last value of a log field, empty
# while it is not logged yet.
field() {
  { BASTION_RELAY_CENTRAL_KEYS="${central:-unset}" "${c[@]}" logs --no-color "$1" 2>/dev/null || true; } |
    { grep -o "\"$2\":\"$3[^\"]*\"" || true; } | tail -1 | cut -d'"' -f4
}

# The entry's certificate and the development certificate of the public
# name (localhost); existing ones are kept.
"$root/scripts/dev-secrets.sh" >/dev/null

central=""
BASTION_RELAY_CENTRAL_KEYS=unset "${c[@]}" up -d --no-deps --wait --wait-timeout 120 relay-entry
for _ in $(seq 30); do
  central=$(field relay-entry key "ssh-ed25519 ")
  [ -n "$central" ] && break
  sleep 1
done
[ -n "$central" ] || { echo "the relay entry printed no key" >&2; exit 1; }

BASTION_RELAY_CENTRAL_KEYS="$central" "${c[@]}" up -d --no-deps access-relay
fp=""
for _ in $(seq 30); do
  fp=$(field access-relay host_key "SHA256:")
  [ -n "$fp" ] && break
  sleep 1
done
[ -n "$fp" ] || { echo "the relay printed no host key" >&2; exit 1; }

# The demonstration provider accepts the relay's callback address too.
sso="$compose/.secrets/demo-sso/config.yaml"
callback="https://$public/api/v1/auth/sso/callback"
if [ -s "$sso" ] && ! grep -qF "$callback" "$sso"; then
  sed -i "s|^    redirectURIs:\$|    redirectURIs:\n      - $callback|" "$sso"
  docker compose -f "$compose/compose.yaml" -f "$compose/compose.demo-ldap.yaml" -f "$compose/compose.demo-sso.yaml" \
    restart demo-sso >/dev/null
  echo "added $callback to the demo identity provider"
fi

cat <<INFO

Access relay started. In the console: Administration > Relays > New relay
  Name          local
  Address       access-relay:7443
  Host key      $fp
  Public name   $public

Through the relay (an external member only, with an authenticator app):
  Console       https://$public   (development certificate: accept the warning)
  SSH           ssh -p $ssh 'user#account@asset'@127.0.0.1
INFO
