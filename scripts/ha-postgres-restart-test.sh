#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# shellcheck disable=SC2046 # $(common host) prints docker options, split on purpose
#
# PostgreSQL of "everything included" (ADR-0146) after a complete stop: a
# cluster that Patroni made from nothing, on two simulated hosts (a, b),
# stopped and started again. Patroni must start on both, and the replica
# follow the primary again. IMAGE: bastionos/ha-node:dev by default.
#
#   1. a makes the cluster, b copies it and is its synchronous standby;
#   2. b then a are stopped for good (their containers removed, as after
#      `docker compose up`), and a starts first, alone: it answers;
#   3. b starts: it streams from a, and the row written before is there.
set -euo pipefail
image=${IMAGE:-bastionos/ha-node:dev}
# Its own name: runners that share one Docker run it at the same time.
net=bos-ha-pgrestart-$$
work=$(mktemp -d)

remove() {
  docker rm -f $(docker ps -aq --filter "label=$net") >/dev/null 2>&1 || true
  docker volume rm $(docker volume ls -q --filter "label=$net") >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
cleanup() { remove; rm -rf "$work"; }
fail() {
  printf 'FAIL: %s\n' "$*" >&2
  for h in a b; do echo "--- PostgreSQL of $h"; docker logs --tail 15 "$net-pg-$h" 2>&1 || true; done
  exit 1
}
trap cleanup EXIT

# The first subnet Docker accepts: another run, or a network of the machine,
# may hold one.
subnet=
for n in $(shuf -i 0-255 -n 20); do
  if docker network create --subnet "10.213.$n.0/24" --label "$net" "$net" >/dev/null 2>&1; then subnet=10.213.$n; break; fi
done
[ -n "$subnet" ] || { echo "FAIL: no free subnet" >&2; exit 1; }
declare -A ip=([a]=$subnet.11 [b]=$subnet.12)

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
for h in a b; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$h" -keyout "$work/$h.key" -out "$work/$h.csr" 2>/dev/null
  printf 'subjectAltName=IP:%s,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\nbasicConstraints=critical,CA:FALSE\n' "${ip[$h]}" > "$work/$h.ext"
  openssl x509 -req -in "$work/$h.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 -extfile "$work/$h.ext" -out "$work/$h.pem" 2>/dev/null
done
for s in pg repl rest; do od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > "$work/$s"; done
chmod 755 "$work"; chmod 644 "$work"/*

for v in etcd pg-a pg-b; do docker volume create --label "$net" "$net-$v" >/dev/null; done
common() { # host
  echo --label "$net" --network "container:$net-$1" -e "BASTION_NODE=$1" -e "BASTION_HA_ADDRESS=${ip[$1]}" \
    -v "$work/$1.pem:/run/secrets/ha_node_cert:ro" -v "$work/$1.key:/run/secrets/ha_node_key:ro" -v "$work/ca.pem:/run/secrets/internal_ca:ro"
}
pg_up() { # host
  docker run -d --name "$net-pg-$1" $(common "$1") -v "$net-pg-$1:/var/lib/postgresql/data" \
    -v "$work/pg:/run/secrets/postgres_password:ro" -v "$work/repl:/run/secrets/ha_replication_password:ro" \
    -v "$work/rest:/run/secrets/ha_patroni_password:ro" -e "BASTION_HA_ETCD_HOSTS=${ip[a]}:2379" "$image" >/dev/null
}
pg_down() { docker stop -t 20 "$net-pg-$1" >/dev/null; docker rm "$net-pg-$1" >/dev/null; }
sql() { # host statement
  docker exec -e "PGPASSWORD=$(cat "$work/pg")" "$net-pg-$1" psql "host=${ip[$1]} dbname=bastionos user=bastionos sslmode=require connect_timeout=3" -Atqc "$2"
}
is() { [ "$(sql "$1" "$2" 2>/dev/null)" = "$3" ]; }
wait_for() { # seconds description command...
  local n=$1 what=$2; shift 2
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  fail "$what"
}
primary="SELECT NOT pg_is_in_recovery()"
in_sync="SELECT count(*) FROM pg_stat_replication WHERE state = 'streaming' AND sync_state = 'sync'"

for h in a b; do
  docker run -d --name "$net-$h" --label "$net" --network "$net" --ip "${ip[$h]}" --entrypoint sleep "$image" infinity >/dev/null
done
docker run -d --name "$net-etcd" $(common a) -v "$net-etcd:/var/lib/etcd" --entrypoint bastionos-etcd "$image" >/dev/null

echo "1. a makes the cluster, b is its synchronous standby"
pg_up a
wait_for 90 "a did not make the cluster" is a "$primary" t
sql a "CREATE TABLE test (at text); INSERT INTO test VALUES ('before')"
# b's copy starts at a checkpoint, which PostgreSQL spreads over minutes
# when much is left to write.
sql a CHECKPOINT
pg_up b
wait_for 90 "b is not a's synchronous standby" is a "$in_sync" 1

echo "2. both stopped, a started alone"
pg_down b
# As after a power cut: a still names b as the standby it waits for.
docker kill "$net-pg-a" >/dev/null; docker rm "$net-pg-a" >/dev/null
pg_up a
wait_for 90 "a's PostgreSQL does not answer after the stop" is a "$primary" t

echo "3. b started"
pg_up b
wait_for 90 "b does not follow a after the stop" is a "$in_sync" 1
is b "SELECT at FROM test" before || fail "the row written before the stop is not on b"
echo "ok: PostgreSQL starts again on both hosts after a complete stop"
