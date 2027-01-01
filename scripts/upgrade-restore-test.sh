#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# The way an installation really lives: the last published version is
# installed with its own bundle and images, upgraded to the images of this
# commit, backed up, lost with every volume and its secrets, restored. An
# account made before must sign in after each step. Needs Docker, curl, and
# the local images bastionos/<name>:dev (scripts/ci/build-images.sh).
#
#   ./scripts/upgrade-restore-test.sh            the newest published version of CHANGELOG.md
#   FROM=1.6.0 ./scripts/upgrade-restore-test.sh another one
set -euo pipefail
cd "$(dirname "$0")/.."
registry=ghcr.io/su2626/bastionos
images=(controlplane ssh-gateway db-gateway web web-browser)
next=99.0.0 # the local images, under a version no release has
t=$(mktemp -d)
h=$t/home
export COMPOSE_PROJECT_NAME=bos-upgrade-$$
export BASTION_BIND_ADDR=${BASTION_BIND_ADDR:-127.0.1.99}
api=http://$BASTION_BIND_ADDR:8080/api/v1

step() { printf '%s ==> %s\n' "$(date -u +%H:%M:%S)" "$*"; }
compose() { (cd "$h/deploy/compose" && docker compose "$@"); }
cleanup() {
  status=$?
  if [ -f "$h/deploy/compose/.env" ]; then
    # OpenBao's logs stay out of the output, as in the CI.
    if [ "$status" != 0 ]; then compose ps -a || true; compose logs --no-color --tail 40 controlplane postgres || true; fi
    compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  for i in "${images[@]}" installer; do docker rmi "$registry/$i:$next" >/dev/null 2>&1 || true; done
  # The restored secrets may belong to the containers' user.
  rm -rf "$t" 2>/dev/null || docker run --rm --user 0:0 --entrypoint sh -v "$t:/t" "$(sed -n 's/^ *image: *\(postgres:[^ ]*\)$/\1/p' deploy/compose/compose.yaml | head -1)" -c 'rm -rf /t/*' || true
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# A cancelled CI job is killed before its cleanup ends, and its stack keeps
# the address of this test. The project is named after the process that
# started it: remove those whose process is gone.
left=$(docker ps -a --format '{{.Label "com.docker.compose.project"}}' | sed -n 's/^bos-upgrade-\([0-9][0-9]*\)$/\1/p' | sort -u)
for pid in $left; do
  [ ! -d "/proc/$pid" ] || continue
  step "removing the stack left by a cancelled run (bos-upgrade-$pid)"
  label=label=com.docker.compose.project=bos-upgrade-$pid
  docker ps -aq --filter "$label" | xargs -r docker rm -fv >/dev/null
  docker volume ls -q --filter "$label" | xargs -r docker volume rm >/dev/null
  docker network ls -q --filter "$label" | xargs -r docker network rm >/dev/null
done

from=${FROM:-}
if [ -z "$from" ]; then
  # The section of a version being released is not published yet.
  for v in $(sed -n 's/^## \[\([0-9][0-9.]*\)\].*/\1/p' CHANGELOG.md | head -3); do
    if docker manifest inspect "$registry/installer:$v" >/dev/null 2>&1; then from=$v; break; fi
  done
  [ -n "$from" ] || fail "no published version found in CHANGELOG.md"
fi

# Signs in as the account of before: its hash is in PostgreSQL, the session
# needs Valkey.
password=upgrade-test-password-0
signs_in() {
  local i code
  for i in $(seq 30); do
    code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
      -d "{\"username\":\"before\",\"password\":\"$password\"}" "$api/auth/login" || true)
    [ "$code" = 200 ] && return 0
    sleep 2
  done
  fail "$1: the account of before cannot sign in (HTTP $code)"
}
healthy() {
  curl -fsS --noproxy '*' "$api/system/health" | grep '"status":"ready"' >/dev/null ||
    fail "$1: $(curl -s --noproxy '*' "$api/system/health")"
}
runs() {
  compose exec -T controlplane service version | grep -F "$2" >/dev/null || fail "$1: version $(compose exec -T controlplane service version)"
}

step "installing $from"
for i in "${images[@]}" installer; do scripts/ci/pull.sh "$registry/$i:$from"; done
cid=$(docker create "$registry/installer:$from" bundle)
mkdir -p "$t/bundle" && docker cp "$cid:/bundle/." "$t/bundle" >/dev/null && docker rm "$cid" >/dev/null
BASTION_HOME="$h" bash "$t/bundle/bastionos" place-bundle "$t/bundle"
export BASTION_INSTALL_NO_PULL=1 BASTION_INSTALL_YES=1 BASTION_INSTALL_HOST=localhost BASTION_TLS_MODE=proxy \
  BASTION_INSTALL_OPENBAO=bundled BASTION_INSTALL_PREMIUM=no BASTION_INSTALL_DEMOS=no \
  BASTION_INSTALL_ADMIN_PASSWORD=$password BASTION_INSTALL_ADMIN_USER=before
"$h/bastionos" install --version "$from" --registry "$registry"
runs "$from" "\"$from\""
healthy "$from"
signs_in "$from"

step "upgrading $from to this commit"
for i in "${images[@]}" installer; do docker tag "bastionos/$i:dev" "$registry/$i:$next"; done
"$h/bastionos" upgrade "$next" --no-backup
grep -qx "BASTION_VERSION=$next" "$h/deploy/compose/.env" || fail "the upgrade did not change the version"
healthy "after the upgrade"
signs_in "after the upgrade"

step "backing up, then losing the volumes and the secrets"
printf 'upgrade-test-passphrase-0123456789\n' >"$t/pass"
export BASTION_BACKUP_PASSPHRASE_FILE=$t/pass
"$h/bastionos" backup "$h/backups/test"
compose down -v
mv "$h/deploy/compose/.secrets" "$t/lost-secrets"

step "restoring"
"$h/bastionos" restore "$h/backups/test"
healthy "after the restore"
signs_in "after the restore"
step "ok: $from installed, upgraded, backed up and restored"
