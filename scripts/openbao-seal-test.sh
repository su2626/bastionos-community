#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# shellcheck disable=SC2046 # $(docker ps ...) prints IDs, split on purpose
#
# "Freeze BastionOS and OpenBao" (ADR-0047) on real OpenBao containers: every
# node is sealed, then opened again, and the secrets read as before.
#
#   1. the bundled OpenBao of one host (openbao.hcl);
#   2. the bundled OpenBao of three hosts (ha.sh), a node restarted, then
#      one out of reach during the freeze;
#   3. an external cluster of three, with its own unseal keys.
#
# The bundled ones are set up by the shipped bootstrap.sh, on top of the
# policy an earlier version left, which gave no right to seal. The control
# plane's side is TestLiveSeal. Needs Docker, openssl, Go.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
image=$(sed -n 's/^ *image: *\(openbao\/openbao:[^ ]*\)$/\1/p' "$root/deploy/compose/compose.yaml" | head -1)
id=bos-bao-seal-$$
work=$(mktemp -d)
remove() {
  docker rm -f $(docker ps -aq --filter "label=$id") >/dev/null 2>&1 || true
  docker volume rm $(docker volume ls -q --filter "label=$id") >/dev/null 2>&1 || true
  docker network rm "$id" >/dev/null 2>&1 || true
  # An interrupted bootstrap leaves files of the services' user.
  rm -rf "$work" 2>/dev/null || docker run --rm --user 0:0 -v "$work:/work" --entrypoint /bin/sh "$image" -c 'rm -rf /work/*' || true
  rm -rf "$work"
}
trap remove EXIT
fail() { echo "FAIL: $*" >&2; docker ps -a --filter "label=$id" >&2; exit 1; }
wait_for() { # seconds what command...
  local end=$(($(date +%s) + $1)) what=$2; shift 2
  while [ "$(date +%s)" -lt "$end" ]; do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  fail "$what"
}

subnet=
for _ in $(seq 20); do
  try=172.31.$((RANDOM % 200 + 40))
  if docker network create --label "$id" --subnet "$try.0/24" "$id" >/dev/null 2>&1; then subnet=$try; break; fi
done
[ -n "$subnet" ] || fail "no free network"
declare -A ip=([s]=$subnet.10 [a]=$subnet.11 [b]=$subnet.12 [w]=$subnet.13 [x]=$subnet.21 [y]=$subnet.22 [z]=$subnet.23)

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
for h in a b w x y z; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$h" -keyout "$work/$h.key" -out "$work/$h.csr" 2>/dev/null
  printf 'subjectAltName=IP:%s,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' "${ip[$h]}" >"$work/$h.ext"
  openssl x509 -req -in "$work/$h.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 \
    -extfile "$work/$h.ext" -out "$work/$h.pem" 2>/dev/null
done
od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$work/unseal"
od -An -N16 -tx1 /dev/urandom | tr -d ' \n' >"$work/root"
od -An -N16 -tx1 /dev/urandom | tr -d ' \n' >"$work/join"
chmod 755 "$work"; chmod 644 "$work"/*
for h in s a b w x y z; do docker volume create --label "$id" "$id-$h" >/dev/null; done

# bootstrap NODE URL: the shipped bootstrap, as `docker compose up` runs it.
# Its first run leaves the policy of an earlier version.
bootstrap() {
  mkdir -p "$work/ids-$1"
  local run=(docker run --rm --label "$id" --network "$id" --user 0:0 -e "BAO_ADDR=$2" -e BAO_CACERT=/run/secrets/internal_ca
    -v "$work/ca.pem:/run/secrets/internal_ca:ro" -v "$work/root:/run/secrets/openbao_dev_root_token:ro"
    -v "$work/join:/run/secrets/openbao_join_token:ro" -v "$root/deploy/compose/openbao/bootstrap.sh:/bootstrap.sh:ro"
    -v "$root/deploy/openbao/policies:/policies:ro" -v "$work/ids-$1:/identities" --entrypoint /bin/sh "$image")
  "${run[@]}" /bootstrap.sh >/dev/null 2>&1 || "${run[@]}" /bootstrap.sh || fail "bootstrap of $1"
  "${run[@]}" -c 'BAO_TOKEN=$(cat /run/secrets/openbao_dev_root_token) bao policy write bastionos-controlplane /policies/controlplane.hcl' >/dev/null
  "${run[@]}" /bootstrap.sh >/dev/null || fail "bootstrap of $1, again"
  # The identities belong to the services' user (65532); the test reads them
  # as whoever runs it. Not a chown: in a rootless Docker the runner's own
  # number is another user of the host.
  "${run[@]}" -c "chmod -R a+rX /identities" || fail "identities of $1"
}
live() { # what node url nodes containers...
  local what=$1 node=$2 url=$3 nodes=$4; shift 4
  echo "$what"
  (cd "$root/libs/go/platform" && env BASTION_TEST_SEAL_CONTAINERS="$*" BASTION_TEST_SEAL_KEYS="${keys:-}" \
    BASTION_OPENBAO_ADDR="$url" BASTION_OPENBAO_NODES="$nodes" BASTION_OPENBAO_CA_FILE="$work/ca.pem" \
    BASTION_OPENBAO_ALLOW_HTTP=true BASTION_OPENBAO_AUTH_METHOD=approle BASTION_OPENBAO_AUTH_ROLE=bastionos-controlplane \
    BASTION_OPENBAO_APPROLE_ROLE_ID_FILE="$work/ids-$node/controlplane/role_id" \
    BASTION_OPENBAO_APPROLE_SECRET_ID_FILE="$work/ids-$node/controlplane/secret_id" \
    NO_PROXY="*" no_proxy="*" go test ./openbao -run '^TestLiveSeal$' -count=1 -v) >"$work/out" 2>&1 ||
    { cat "$work/out" >&2; fail "$what"; }
  sed -n 's/^ *seal_live_test.go:[0-9]*: /   /p' "$work/out"
}
answers() { local rc=0; docker exec "$1" bao status >/dev/null 2>&1 || rc=$?; [ "$rc" -ne 1 ]; }

docker run -d --name "$id-s" --hostname openbao --network-alias openbao --label "$id" --network "$id" --ip "${ip[s]}" -v "$id-s:/openbao/file" \
  -v "$root/deploy/compose/openbao/openbao.hcl:/openbao/config/openbao.hcl:ro" \
  -v "$work/unseal:/run/secrets/openbao_unseal_key:ro" -e BAO_ADDR=http://127.0.0.1:8200 "$image" server >/dev/null
wait_for 60 "the single OpenBao does not answer" answers "$id-s"
bootstrap s http://openbao:8200
live "1. bundled, one host" s "http://${ip[s]}:8200" "${ip[s]}" "$id-s"

for h in a b w; do
  docker run -d --name "$id-$h" --label "$id" --network "$id" --ip "${ip[$h]}" -v "$id-$h:/openbao/file" \
    -v "$root/deploy/compose/openbao/ha.sh:/openbao/ha.sh:ro" -v "$work/unseal:/run/secrets/openbao_unseal_key:ro" \
    -v "$work/ca.pem:/run/secrets/internal_ca:ro" -v "$work/$h.pem:/run/secrets/ha_node_cert:ro" \
    -v "$work/$h.key:/run/secrets/ha_node_key:ro" -e "BASTION_NODE=$h" -e "BASTION_HA_ADDRESS=${ip[$h]}" \
    -e "BASTION_HA_OPENBAO_PEERS=${ip[a]},${ip[b]},${ip[w]}" -e "BAO_ADDR=https://${ip[$h]}:8200" \
    -e BAO_CACERT=/run/secrets/internal_ca --entrypoint /bin/sh "$image" /openbao/ha.sh >/dev/null
  [ "$h" != a ] || { wait_for 60 "a does not answer" answers "$id-a"; bootstrap a "https://${ip[a]}:8200"; }
done
for h in b w; do wait_for 90 "$h did not join" docker exec "$id-$h" bao status; done
live "2. bundled, three hosts" a "https://${ip[a]}:8200" "${ip[a]},${ip[b]},${ip[w]}" "$id-a" "$id-b" "$id-w"

# The customer's own cluster: Shamir keys, no BASTION_OPENBAO_NODES.
for h in x y z; do
  {
    printf 'storage "raft" {\n  path = "/openbao/file"\n  node_id = "%s"\n' "$h"
    for p in x y z; do
      [ "$p" = "$h" ] || printf '  retry_join {\n    leader_api_addr = "https://%s:8200"\n    leader_ca_cert_file = "/tls/ca.pem"\n  }\n' "${ip[$p]}"
    done
    printf '}\nlistener "tcp" {\n  address = "0.0.0.0:8200"\n  tls_cert_file = "/tls/%s.pem"\n  tls_key_file = "/tls/%s.key"\n}\n' "$h" "$h"
    printf 'api_addr = "https://%s:8200"\ncluster_addr = "https://%s:8201"\nui = false\n' "${ip[$h]}" "${ip[$h]}"
  } >"$work/$h.hcl"
  chmod 644 "$work/$h.hcl"
  docker run -d --name "$id-$h" --label "$id" --network "$id" --ip "${ip[$h]}" -v "$id-$h:/openbao/file" \
    -v "$work/$h.hcl:/openbao/config/x.hcl:ro" -v "$work/ca.pem:/tls/ca.pem:ro" -v "$work/$h.pem:/tls/$h.pem:ro" -v "$work/$h.key:/tls/$h.key:ro" \
    -e "BAO_ADDR=https://${ip[$h]}:8200" -e BAO_CACERT=/tls/ca.pem "$image" server >/dev/null
  wait_for 60 "$h does not answer" answers "$id-$h"
done
init=$(docker exec "$id-x" bao operator init -key-shares=3 -key-threshold=2 -format=json | tr -d ' \n')
printf '%s' "$init" | sed 's/.*"unseal_keys_b64":\["\([^"]*\)","\([^"]*\)".*/\1 \2/' >"$work/keys"
token=$(printf '%s' "$init" | sed 's/.*"root_token":"\([^"]*\)".*/\1/')
unset init
for h in x y z; do
  wait_for 60 "$h did not join" sh -c "docker exec $id-$h bao status | grep -q 'Initialized *true'"
  for k in $(cat "$work/keys"); do docker exec "$id-$h" bao operator unseal "$k" >/dev/null; done
  wait_for 60 "$h does not open" docker exec "$id-$h" bao status
done
x() { docker exec -i -e "BAO_TOKEN=$token" "$id-x" bao "$@"; }
wait_for 60 "no leader" x secrets list
x secrets enable -path=bastionos-kv -version=2 kv >/dev/null
x auth enable approle >/dev/null
(cd "$root" && env BASTION_OPENBAO_ADDR=https://openbao.invalid:8200 go run ./services/controlplane/cmd/controlplane openbao policy --allow-seal) |
  x policy write bastionos-controlplane - >/dev/null
x write auth/approle/role/bastionos-controlplane token_policies=bastionos-controlplane token_no_default_policy=true token_ttl=1h >/dev/null
mkdir -p "$work/ids-x/controlplane"
x read -field=role_id auth/approle/role/bastionos-controlplane/role-id >"$work/ids-x/controlplane/role_id"
x write -f -field=secret_id auth/approle/role/bastionos-controlplane/secret-id >"$work/ids-x/controlplane/secret_id"
keys=$work/keys live "3. external cluster, the address of one node" x "https://${ip[x]}:8200" "" "$id-x" "$id-y" "$id-z"
echo "ok: OpenBao sealed whole, and opened again"
