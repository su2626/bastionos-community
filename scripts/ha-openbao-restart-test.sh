#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# shellcheck disable=SC2046 # $(docker ps ...) prints IDs, split on purpose
#
# The replicated OpenBao of "everything included" (ADR-0146,
# deploy/compose/openbao/ha.sh) after a complete stop of the three hosts:
# the members that joined must come back as members, never as a cluster of
# their own. Three containers on one Docker network stand for the hosts a
# (the former single host), b and w.
#
#   1. a single host's OpenBao with a secret, taken over by a; b and w join;
#   2. the three stopped, then started together: one cluster of three;
#   3. the same with the volumes as 1.6.0 to 1.6.3 left them (no marker on
#      the members that joined), as after an upgrade;
#   4. the leader stopped: the two others still answer and accept writes;
#   5. w replaced by an upgrade: it announces its new version (the control
#      planes of the other hosts read it with its health).
#
# HA_SH names another ha.sh to try. Needs Docker, openssl.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
ha_sh=${HA_SH:-$root/deploy/compose/openbao/ha.sh}
image=$(sed -n 's/^ *image: *\(openbao\/openbao:[^ ]*\)$/\1/p' "$root/deploy/compose/compose.yaml" | head -1)
id=bos-bao-restart-$$
work=$(mktemp -d)
remove() {
  docker rm -f $(docker ps -aq --filter "label=$id") >/dev/null 2>&1 || true
  docker volume rm $(docker volume ls -q --filter "label=$id") >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap remove EXIT
fail() {
  echo "FAIL: $*" >&2
  for h in a b w; do
    echo "--- $h" >&2
    docker logs "$id-$h" 2>&1 | grep -iE "recovery|not in configuration|error" | tail -5 >&2 || true
  done
  exit 1
}
wait_for() { # seconds what command...
  local end=$(($(date +%s) + $1)) what=$2; shift 2
  while [ "$(date +%s)" -lt "$end" ]; do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  fail "$what"
}

# A free network: other runs may share this Docker daemon.
subnet=
for _ in $(seq 20); do
  try=172.31.$((RANDOM % 200 + 40))
  if docker network create --label "$id" --subnet "$try.0/24" "$id" >/dev/null 2>&1; then subnet=$try; break; fi
done
[ -n "$subnet" ] || { echo "FAIL: no free network" >&2; exit 1; }
declare -A ip=([a]=$subnet.11 [b]=$subnet.12 [w]=$subnet.13)

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
for h in a b w; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$h" -keyout "$work/$h.key" -out "$work/$h.csr" 2>/dev/null
  printf 'subjectAltName=IP:%s,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' "${ip[$h]}" >"$work/$h.ext"
  openssl x509 -req -in "$work/$h.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
    -extfile "$work/$h.ext" -out "$work/$h.pem" 2>/dev/null
done
od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$work/unseal"
cp "$ha_sh" "$work/ha.sh"
chmod 755 "$work"; chmod 644 "$work"/*

for h in a b w; do docker volume create --label "$id" "$id-$h" >/dev/null; done

echo "1. a single host's OpenBao, taken over by a; b and w join"
docker run -d --name "$id-single" --label "$id" -v "$id-a:/openbao/file" \
  -v "$root/deploy/compose/openbao/openbao.hcl:/openbao/config/openbao.hcl:ro" \
  -v "$work/unseal:/run/secrets/openbao_unseal_key:ro" -e BAO_ADDR=http://127.0.0.1:8200 "$image" server >/dev/null
single() { docker exec -e "BAO_TOKEN=${token:-}" "$id-single" bao "$@"; }
answers() { local rc=0; single status || rc=$?; [ "$rc" -ne 1 ]; }
wait_for 60 "the single OpenBao does not answer" answers
token=$(single operator init -recovery-shares=1 -recovery-threshold=1 -format=json | sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p')
[ -n "$token" ] || fail "no root token"
wait_for 60 "the single OpenBao is sealed" single secrets list
single secrets enable -path=secret -version=2 kv >/dev/null
single kv put secret/test value=single >/dev/null
docker stop "$id-single" >/dev/null; docker rm "$id-single" >/dev/null

version=1.0.0
start() { # host
  docker run -d --name "$id-$1" --label "$id" --network "$id" --ip "${ip[$1]}" -v "$id-$1:/openbao/file" \
    -v "$work/ha.sh:/openbao/ha.sh:ro" -v "$work/unseal:/run/secrets/openbao_unseal_key:ro" \
    -v "$work/ca.pem:/run/secrets/internal_ca:ro" -v "$work/$1.pem:/run/secrets/ha_node_cert:ro" \
    -v "$work/$1.key:/run/secrets/ha_node_key:ro" -e "BASTION_NODE=$1" -e "BASTION_VERSION=$version" -e "BASTION_HA_ADDRESS=${ip[$1]}" \
    -e "BASTION_HA_OPENBAO_PEERS=${ip[a]},${ip[b]},${ip[w]}" -e "BAO_ADDR=https://${ip[$1]}:8200" \
    -e BAO_CACERT=/run/secrets/internal_ca --entrypoint /bin/sh "$image" /openbao/ha.sh >/dev/null
}
bao() { docker exec -e "BAO_TOKEN=$token" "$id-$1" bao "${@:2}"; }
reads() { [ "$(bao "$1" kv get -field=value secret/test)" = "$2" ]; }
voters() { bao "$1" operator raft list-peers -format=json | grep -c '"voter": *true'; }
three() { [ "$(voters "$1")" = 3 ]; }
healthy() { # value: one cluster of three, seen the same from each host
  for h in a b w; do
    wait_for 90 "$h does not see a cluster of three voters" three "$h"
    wait_for 60 "$h does not read the secret" reads "$h" "$1"
  done
}
start a
wait_for 90 "a did not take the single host's data over" reads a single
start b; start w
healthy single

echo "2. the three hosts stopped, then started together"
docker stop "$id-a" "$id-b" "$id-w" >/dev/null
docker start "$id-a" "$id-b" "$id-w" >/dev/null
healthy single
# Reads are answered before the new leader takes writes.
wait_for 60 "no write after the restart" bao b kv put secret/test value=restarted
healthy restarted

echo "3. again, with the volumes of a cluster installed by 1.6.0 to 1.6.3"
docker stop "$id-a" "$id-b" "$id-w" >/dev/null
for h in b w; do
  docker run --rm -v "$id-$h:/d" --entrypoint /bin/rm "$image" -f /d/bastionos-ha
done
docker start "$id-a" "$id-b" "$id-w" >/dev/null
healthy restarted

echo "4. the leader stopped"
leader=
find_leader() {
  for h in a b w; do
    if [[ $(bao "$h" status -format=json) =~ \"is_self\":\ *true ]]; then leader=$h; return 0; fi
  done
  return 1
}
wait_for 60 "no leader" find_leader
docker stop "$id-$leader" >/dev/null
for h in a b w; do [ "$h" = "$leader" ] || other=$h; done
wait_for 60 "no write with $leader stopped" bao "$other" kv put secret/test value=failover
docker start "$id-$leader" >/dev/null
healthy failover

echo "5. the witness replaced by an upgrade announces its new version"
announces() { # host version
  [ "$(docker exec "$id-$1" wget -S -q -O /dev/null --no-check-certificate "https://${ip[$1]}:8200/v1/sys/health?standbyok=true" 2>&1 |
    tr -d '\r' | sed -n 's/^ *[Xx]-[Bb]astion[Oo][Ss]-[Vv]ersion: *//p')" = "$2" ]
}
wait_for 30 "w does not announce its version" announces w 1.0.0
docker rm -f "$id-w" >/dev/null
version=1.0.1
start w
wait_for 60 "w does not announce its new version" announces w 1.0.1
healthy failover
echo "ok: the replicated OpenBao survives a complete stop"
