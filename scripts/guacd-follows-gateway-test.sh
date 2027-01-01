#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
#
# guacd shares the SSH gateway's network namespace. When the gateway
# restarts by itself, guacd must come back beside it, without anyone
# restarting it. The compose file's own guacd service, with a stand-in for
# the gateway. Needs Docker with Compose, and python3.
set -euo pipefail
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=guacdtest$$
config=$(docker compose -f deploy/compose/compose.yaml config --format json 2>/dev/null |
  python3 -c '
import json, sys
s = json.load(sys.stdin)["services"]["guacd"]
s.pop("volumes", None)
s["depends_on"] = {"ssh-gateway": {"condition": "service_started", "restart": True}}
gw = {"image": s["image"], "restart": "unless-stopped", "entrypoint": ["sleep", "infinity"], "init": True}
# config leaves the $ of the script as they are: escaped again to be read twice.
print(json.dumps({"services": {"guacd": s, "ssh-gateway": gw}}).replace("$$", "$").replace("$", "$$"))')
compose() { docker compose -f - "$@" <<<"$config"; }
guacd() { docker inspect -f "$1" "$COMPOSE_PROJECT_NAME-guacd-1"; }
trap 'compose down -t 1 >/dev/null 2>&1' EXIT
wait_reached() {
  local i
  for ((i = 0; i < $1; i++)); do
    if docker exec "$COMPOSE_PROJECT_NAME-ssh-gateway-1" nc -z 127.0.0.1 4822 2>/dev/null; then return 0; fi
    sleep 1
  done
  docker logs --tail 20 "$COMPOSE_PROJECT_NAME-guacd-1"
  return 1
}
compose up -d --quiet-pull
wait_reached 20 || { echo "FAIL: guacd is not reached at the start"; exit 1; }
sleep 12
[ "$(guacd '{{.RestartCount}}')" = 0 ] || { echo "FAIL: guacd restarts beside a gateway that runs"; exit 1; }
# The gateway's process ends: Docker starts it again, in a new namespace.
docker exec -u 0 "$COMPOSE_PROJECT_NAME-ssh-gateway-1" pkill -x sleep || true
sleep 2
wait_reached 40 || { echo "FAIL: guacd did not follow the gateway"; exit 1; }
echo "ok: guacd follows a gateway that restarts by itself"
start=$SECONDS
docker stop -t 10 "$COMPOSE_PROJECT_NAME-guacd-1" >/dev/null
[ $((SECONDS - start)) -lt 8 ] || { echo "FAIL: guacd does not stop when asked"; exit 1; }
echo "ok: guacd stops when asked"
