#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Starts the web administration interface of the test lab
# (deploy/compose/compose.lab-web.yaml) beside a running Compose stack,
# checks that it answers, and prints the web assets to create in the console
# (ADR-0125). After a test, --state shows the sign-ins the interface saw:
# each one the bastion's browser made with the stored credential.
# Development and tests only.
#
#   scripts/lab-web.sh           # build, start, check, print
#   scripts/lab-web.sh --state   # sign-ins seen so far
#   scripts/lab-web.sh --down    # stop and remove it
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
compose="$root/deploy/compose"
files="-f $compose/compose.yaml -f $compose/compose.lab-web.yaml"
port="${BASTION_LAB_WEB_PORT:-18843}"
user="${BASTION_LAB_WEB_USER:-admin}"
password="${BASTION_LAB_WEB_PASSWORD:-lab-password}"

case "${1:-}" in
  --down)
    # shellcheck disable=SC2086
    docker compose $files rm --stop --force lab-web
    exit 0 ;;
  --state)
    curl -fsSk "https://127.0.0.1:$port/lab/state"; echo
    exit 0 ;;
  "") ;;
  *) echo "usage: $0 [--state|--down]" >&2; exit 2 ;;
esac

# shellcheck disable=SC2086
docker compose $files up -d --build lab-web

i=0
until curl -fsk -o /dev/null "https://127.0.0.1:$port/login"; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || { echo "lab-web does not answer on 127.0.0.1:$port" >&2; exit 1; }
  sleep 1
done
# The form signs in with the lab's credential and refuses another one.
curl -fsSk -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"$user\",\"password\":\"$password\"}" "https://127.0.0.1:$port/api/login" >/dev/null \
  || { echo "lab-web refuses its own credential" >&2; exit 1; }
if curl -fsSk -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"$user\",\"password\":\"wrong\"}" "https://127.0.0.1:$port/api/login" >/dev/null 2>&1; then
  echo "lab-web accepts a wrong password" >&2; exit 1
fi
test "$(curl -sk -o /dev/null -w '%{http_code}' "https://127.0.0.1:$port/basic/")" = 401 \
  || { echo "lab-web /basic/ does not ask for HTTP authentication" >&2; exit 1; }

fp=$(echo | openssl s_client -connect "127.0.0.1:$port" 2>/dev/null | openssl x509 -noout -pubkey 2>/dev/null \
  | openssl pkey -pubin -outform der 2>/dev/null | openssl dgst -sha256 -c 2>/dev/null | sed 's/^.*= //')

cat <<EOT

Lab web interface started. In the console, Assets > new asset, platform "Web":

  1. Sign-in form (drawn by JavaScript after a second)
       name      lab-web-form
       address   lab-web        port 8443
       web       https, path /, sign-in "form" (no selector needed)
       account   $user / $password

  2. HTTP authentication
       name      lab-web-basic
       address   lab-web        port 8443
       web       https, path /basic/, sign-in "basic"
       account   $user / $password

Give yourself access with a rule (protocol "web"), then open each asset from
"My access". The first opening pins the certificate (self-signed); its key
fingerprint, as the asset page shows it:
  $fp

Expected: the page opens already signed in, the password never shown; the
session is in the recordings. The sign-ins the interface saw:
  scripts/lab-web.sh --state     (form_ok and basic_ok go up by one each)
Stop: scripts/lab-web.sh --down
EOT
