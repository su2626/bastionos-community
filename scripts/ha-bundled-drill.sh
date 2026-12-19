#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# shellcheck disable=SC2046 # $(common host) prints docker options, split on purpose
#
# Drill of the replicated shared services of "everything included"
# (ADR-0146) on three simulated hosts: a, b (full) and w (witness), each a
# network namespace of its own on one Docker network, as the Compose
# services run on the host's network. It uses the image bastionos/ha-node
# (IMAGE, default bastionos/ha-node:dev) and runs:
#
#   1. a single host's PostgreSQL (the bundled postgres:17-alpine) with
#      data, stopped;
#   2. a's etcd alone, w's then b's joining it; a's Patroni taking that
#      data directory over; b's Patroni copying the primary;
#   3. a client through the multi-host URL BastionOS uses
#      (target_session_attrs=read-write) writing, the replica in sync;
#   4. a's PostgreSQL killed: b promoted, the client writing again, no
#      committed row lost;
#   5. a back: it follows b (pg_rewind);
#   6. the witness's etcd stopped: the cluster goes on (two of three);
#   7. a single host's OpenBao (the bundled one, raft, static seal) with a
#      secret, taken over by a's member (deploy/compose/openbao/ha.sh), w
#      and b joining it; the leader killed: the secret is still read, the
#      leader back as a member;
#   8. each full host's SeaweedFS (deploy/compose/seaweedfs/ha.sh) and the
#      copy in both directions: an object written on either host is read
#      on the other; a's stopped, writes on b go on and reach a when it is
#      back; the filer refuses an unsigned request.
#
# Measures are printed with the prefix "measured:". KEEP=1 keeps the
# containers and network.
set -euo pipefail
image=${IMAGE:-bastionos/ha-node:dev}
bao_image=openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9
root=$(cd "$(dirname "$0")/.." && pwd)
sw_image=chrislusf/seaweedfs:4.54@sha256:4b42c212543a0acd4c0e675215ecdcaf62a186ef98def76c7e12701871222d15
pg_image=postgres:17-alpine@sha256:a77aa70e641402a21411b92b721c58d10f23b50ae5fdd2333efd22d166e1e5f7
net=bos-ha-drill
subnet=172.31.240
work=$(mktemp -d)
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
measured() { printf 'measured: %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; dump; exit 1; }
declare -A ip=([a]=$subnet.11 [b]=$subnet.12 [w]=$subnet.13)

remove() {
  docker rm -f $(docker ps -aq --filter "label=bos-ha-drill") >/dev/null 2>&1 || true
  docker volume rm $(docker volume ls -q --filter "label=bos-ha-drill") >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
cleanup() {
  [ -n "${KEEP:-}" ] || remove
  rm -rf "$work"
}
dump() {
  for c in $(docker ps -a --filter "label=bos-ha-drill" --format '{{.Names}}'); do
    echo "--- $c"; docker logs --tail 15 "$c" 2>&1 || true
  done
}
trap cleanup EXIT
remove

# The installation's internal CA and a certificate per host (bastionos
# mints them from .secrets/internal-tls the same way).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=drill CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
for h in a b w; do
  mkdir -p "$work/$h"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$h" -keyout "$work/$h/key.pem" -out "$work/$h/csr" 2>/dev/null
  printf 'subjectAltName=IP:%s,IP:127.0.0.1,DNS:%s\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' "${ip[$h]}" "$h" > "$work/$h/ext"
  openssl x509 -req -in "$work/$h/csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial -days 2 -extfile "$work/$h/ext" -out "$work/$h/cert.pem" 2>/dev/null
  cp "$work/ca.pem" "$work/$h/ca.pem"
  chmod 644 "$work/$h"/*.pem
done
od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > "$work/pg_pw"
od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > "$work/repl_pw"
od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > "$work/rest_pw"
chmod 644 "$work"/*_pw

docker network create --subnet "$subnet.0/24" --label bos-ha-drill "$net" >/dev/null
for h in a b w; do
  # The host: a network namespace with its address.
  docker run -d --name "bos-ha-$h" --label bos-ha-drill --network "$net" --ip "${ip[$h]}" --entrypoint sleep "$image" infinity >/dev/null
  docker volume create --label bos-ha-drill "bos-ha-pg-$h" >/dev/null
  docker volume create --label bos-ha-drill "bos-ha-etcd-$h" >/dev/null
  docker volume create --label bos-ha-drill "bos-ha-bao-$h" >/dev/null
done
od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$work/unseal_key"
chmod 644 "$work/unseal_key"
od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$work/sw_key"
printf 'drillaccess' > "$work/s3_ak"; od -An -N16 -tx1 /dev/urandom | tr -d ' \n' > "$work/s3_sk"
chmod 644 "$work/sw_key" "$work/s3_ak" "$work/s3_sk"
common() { # host
  echo --network "container:bos-ha-$1" --label bos-ha-drill \
    -v "$work/$1/cert.pem:/run/secrets/ha_node_cert:ro" -v "$work/$1/key.pem:/run/secrets/ha_node_key:ro" \
    -v "$work/$1/ca.pem:/run/secrets/internal_ca:ro" -e "BASTION_NODE=$1" -e "BASTION_HA_ADDRESS=${ip[$1]}"
}
etcd_up() { # host [join]
  docker run -d --name "bos-ha-etcd-$1" $(common "$1") -v "bos-ha-etcd-$1:/var/lib/etcd" \
    ${2:+-e BASTION_HA_ETCD_JOIN=https://${ip[a]}:2379} --entrypoint bastionos-etcd "$image" >/dev/null
}
pg_up() { # host
  docker run -d --name "bos-ha-pg-$1" $(common "$1") -v "bos-ha-pg-$1:/var/lib/postgresql/data" \
    -v "$work/pg_pw:/run/secrets/postgres_password:ro" -v "$work/repl_pw:/run/secrets/ha_replication_password:ro" \
    -v "$work/rest_pw:/run/secrets/ha_patroni_password:ro" \
    -e "BASTION_HA_ETCD_HOSTS=${ip[a]}:2379,${ip[b]}:2379,${ip[w]}:2379" "$image" >/dev/null
}
etcdctl() { docker exec "bos-ha-etcd-a" etcdctl --endpoints="https://${ip[a]}:2379" --cacert=/run/secrets/internal_ca \
  --cert=/run/secrets/ha_node_cert --key=/run/secrets/ha_node_key "$@"; }
patronictl() { docker exec "bos-ha-pg-$1" /opt/patroni/bin/patronictl -c /tmp/bastionos-ha/patroni.yml "${@:2}"; }
url="host=${ip[a]},${ip[b]} port=5432 dbname=bastionos user=bastionos sslmode=verify-full sslrootcert=/ca.pem target_session_attrs=read-write connect_timeout=3"
sql() { docker run --rm --label bos-ha-drill --network "$net" -v "$work/ca.pem:/ca.pem:ro" -e "PGPASSWORD=$(cat "$work/pg_pw")" \
  --entrypoint psql "$pg_image" "$url" -Atqc "$1"; }
leader() { patronictl "$1" list -f json 2>/dev/null | tr '{' '\n' | grep '"Role": "Leader"' | sed -n 's/.*"Member": "\([a-z]*\)".*/\1/p'; }
wait_for() { # seconds description command...
  local n=$1 what=$2; shift 2
  for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  fail "$what"
}

log "1. single host: bundled PostgreSQL with data"
docker run -d --name bos-ha-single --label bos-ha-drill -v bos-ha-pg-a:/var/lib/postgresql/data \
  -v "$work/pg_pw:/pw:ro" -e POSTGRES_USER=bastionos -e POSTGRES_DB=bastionos -e POSTGRES_PASSWORD_FILE=/pw "$pg_image" >/dev/null
wait_for 60 "single PostgreSQL not ready" docker exec bos-ha-single pg_isready -U bastionos -d bastionos
sleep 2
wait_for 30 "single PostgreSQL not ready" docker exec bos-ha-single psql -U bastionos -d bastionos -qc "SELECT 1"
docker exec bos-ha-single psql -U bastionos -d bastionos -qc "CREATE TABLE drill (id serial PRIMARY KEY, at text); INSERT INTO drill (at) VALUES ('single')"
docker stop bos-ha-single >/dev/null && docker rm bos-ha-single >/dev/null

log "2. etcd: a alone, then w and b join"
etcd_up a
wait_for 60 "a's etcd not healthy" etcdctl endpoint health
etcd_up w join
wait_for 90 "w did not join etcd" sh -c "[ \$(docker exec bos-ha-etcd-a etcdctl --endpoints=https://${ip[a]}:2379 --cacert=/run/secrets/internal_ca --cert=/run/secrets/ha_node_cert --key=/run/secrets/ha_node_key member list | grep -c started) -eq 2 ]"
etcd_up b join
wait_for 90 "b did not join etcd" sh -c "[ \$(docker exec bos-ha-etcd-a etcdctl --endpoints=https://${ip[a]}:2379 --cacert=/run/secrets/internal_ca --cert=/run/secrets/ha_node_cert --key=/run/secrets/ha_node_key member list | grep -c started) -eq 3 ]"
measured "etcd: a started alone, w and b added themselves: $(etcdctl member list | grep -c started) members started"

log "2. Patroni: a takes the data over, b copies it"
pg_up a
wait_for 120 "a is not the leader" sh -c "[ \"\$(docker exec bos-ha-pg-a /opt/patroni/bin/patronictl -c /tmp/bastionos-ha/patroni.yml list -f json 2>/dev/null | grep -o '\"Member\": \"a\", \"Host\": \"[^\"]*\", \"Role\": \"Leader\"')\" != '' ]"
[ "$(sql "SELECT at FROM drill WHERE id = 1")" = single ] || fail "the single host's row is not in the cluster"
measured "a's Patroni took the single host's data directory over: its row is read through the cluster"
pg_up b
wait_for 180 "b is not a streaming replica" sh -c "docker exec bos-ha-pg-b /opt/patroni/bin/patronictl -c /tmp/bastionos-ha/patroni.yml list -f json | grep -q '\"Member\": \"b\".*\"State\": \"streaming\"'"
wait_for 60 "b is not the synchronous standby" sh -c "docker exec bos-ha-pg-a /opt/patroni/bin/patronictl -c /tmp/bastionos-ha/patroni.yml list -f json | grep -q '\"Member\": \"b\".*\"Role\": \"Sync Standby\"'"
measured "b copied the primary and streams as the synchronous standby"

log "3. writes through the multi-host URL"
for i in $(seq 20); do sql "INSERT INTO drill (at) VALUES ('before-$i')" >/dev/null; done
before=$(sql "SELECT count(*) FROM drill")
measured "20 rows written through host=a,b target_session_attrs=read-write; $before rows"

log "4. a's PostgreSQL killed"
start=$(date +%s)
docker kill bos-ha-pg-a >/dev/null
wait_for 90 "b was not promoted" sh -c "docker exec bos-ha-pg-b /opt/patroni/bin/patronictl -c /tmp/bastionos-ha/patroni.yml list -f json | grep -q '\"Member\": \"b\".*\"Role\": \"Leader\"'"
promoted=$(( $(date +%s) - start ))
wait_for 60 "no write after the failover" sql "INSERT INTO drill (at) VALUES ('after')"
written=$(( $(date +%s) - start ))
after=$(sql "SELECT count(*) FROM drill")
[ "$after" -eq $((before + 1)) ] || fail "rows: $before before, $after after one more (a committed row was lost)"
measured "a killed: b promoted in ${promoted} s, writes again in ${written} s, no committed row lost ($after rows)"

log "5. a back"
docker rm bos-ha-pg-a >/dev/null
pg_up a
wait_for 180 "a does not follow b" sh -c "docker exec bos-ha-pg-b /opt/patroni/bin/patronictl -c /tmp/bastionos-ha/patroni.yml list -f json | grep -q '\"Member\": \"a\".*\"State\": \"streaming\"'"
measured "a back: it follows b, streaming"

log "6. the witness's etcd stopped"
docker stop bos-ha-etcd-w >/dev/null
sleep 5
wait_for 30 "no write with the witness down" sql "INSERT INTO drill (at) VALUES ('witness-down')"
measured "witness's etcd stopped: the cluster goes on, writes pass"
docker start bos-ha-etcd-w >/dev/null

log "7. OpenBao: the single host's, then a cluster of three"
docker run -d --name bos-ha-bao-single --label bos-ha-drill -v bos-ha-bao-a:/openbao/file \
  -v "$root/deploy/compose/openbao/openbao.hcl:/openbao/config/openbao.hcl:ro" \
  -v "$work/unseal_key:/run/secrets/openbao_unseal_key:ro" -e BAO_ADDR=http://127.0.0.1:8200 "$bao_image" server >/dev/null
wait_for 60 "single OpenBao not answering" sh -c "docker exec bos-ha-bao-single bao status >/dev/null 2>&1; [ \$? -ne 1 ]"
token=$(docker exec bos-ha-bao-single bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json | sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p')
[ -n "$token" ] || fail "single OpenBao: no root token"
wait_for 60 "single OpenBao not unsealed" sh -c "docker exec -e BAO_TOKEN=$token bos-ha-bao-single bao secrets list"
docker exec -e "BAO_TOKEN=$token" bos-ha-bao-single bao secrets enable -path=secret -version=2 kv >/dev/null
docker exec -e "BAO_TOKEN=$token" bos-ha-bao-single bao kv put secret/drill value=single >/dev/null
docker stop bos-ha-bao-single >/dev/null && docker rm bos-ha-bao-single >/dev/null
peers="${ip[a]},${ip[b]},${ip[w]}"
bao_up() { # host
  docker run -d --name "bos-ha-bao-$1" $(common "$1") -v "bos-ha-bao-$1:/openbao/file" \
    -v "$root/deploy/compose/openbao/ha.sh:/openbao/ha.sh:ro" -v "$work/unseal_key:/run/secrets/openbao_unseal_key:ro" \
    -e "BASTION_HA_OPENBAO_PEERS=$peers" -e "BAO_ADDR=https://${ip[$1]}:8200" -e BAO_CACERT=/run/secrets/internal_ca \
    --entrypoint /bin/sh "$bao_image" /openbao/ha.sh >/dev/null
}
bao() { # host args...
  docker exec -e "BAO_TOKEN=$token" "bos-ha-bao-$1" bao "${@:2}"
}
secret() { bao "$1" kv get -field=value secret/drill; }
voters() { bao "$1" operator raft list-peers -format=json | grep -o '"voter": *true' | wc -l; }
bao_up a
wait_for 90 "a's OpenBao did not take the single host's data over" sh -c "[ \"\$(docker exec -e BAO_TOKEN=$token bos-ha-bao-a bao kv get -field=value secret/drill)\" = single ]"
measured "a's OpenBao took the single host's raft data over (node ID kept, address rewritten): its secret is read"
bao_up w
bao_up b
wait_for 180 "w and b did not join OpenBao" sh -c "[ \"\$(docker exec -e BAO_TOKEN=$token bos-ha-bao-a bao operator raft list-peers -format=json | grep -o '\"voter\": *true' | wc -l)\" -eq 3 ]"
wait_for 60 "b's OpenBao is sealed" sh -c "[ \"\$(docker exec -e BAO_TOKEN=$token bos-ha-bao-b bao kv get -field=value secret/drill)\" = single ]"
measured "OpenBao: w and b joined by themselves (retry_join, unsealed by the shared static key): $(voters a) voters, the secret read on b"
bao b kv put secret/drill value=cluster >/dev/null
start=$(date +%s)
docker kill bos-ha-bao-a >/dev/null
wait_for 60 "no OpenBao leader after a was killed" sh -c "[ \"\$(docker exec -e BAO_TOKEN=$token bos-ha-bao-b bao kv get -field=value secret/drill)\" = cluster ]"
measured "a's OpenBao killed: the secret written before is read on b $(( $(date +%s) - start )) s later"
bao w kv put secret/drill value=without-a >/dev/null || fail "no write with a's OpenBao down"
docker rm bos-ha-bao-a >/dev/null
bao_up a
wait_for 120 "a's OpenBao did not come back as a member" sh -c "[ \"\$(docker exec -e BAO_TOKEN=$token bos-ha-bao-a bao kv get -field=value secret/drill)\" = without-a ]"
measured "a's OpenBao back: a member again, it reads what was written without it ($(voters b) voters)"

log "8. SeaweedFS on a and b, copied both ways"
sw_up() { # host
  docker run -d --name "bos-ha-sw-$1" $(common "$1") -v "$root/deploy/compose/seaweedfs/ha.sh:/seaweedfs/ha.sh:ro" \
    -v "$work/sw_key:/run/secrets/ha_seaweed_jwt_key:ro" -v "$work/s3_ak:/run/secrets/s3_access_key:ro" \
    -v "$work/s3_sk:/run/secrets/s3_secret_key:ro" --entrypoint /bin/sh "$sw_image" /seaweedfs/ha.sh server >/dev/null
}
sync_up() { # host peer
  docker run -d --name "bos-ha-sync-$1" $(common "$1") -v "$root/deploy/compose/seaweedfs/ha.sh:/seaweedfs/ha.sh:ro" \
    -v "$work/sw_key:/run/secrets/ha_seaweed_jwt_key:ro" -e "BASTION_HA_STORAGE_PEER=${ip[$2]}" \
    --entrypoint /bin/sh "$sw_image" /seaweedfs/ha.sh sync >/dev/null
}
s3() { # host method path [data]
  curl -fsS --aws-sigv4 aws:amz:us-east-1:s3 --user "$(cat "$work/s3_ak"):$(cat "$work/s3_sk")" \
    -X "$2" ${4:+--data-binary "$4"} "http://${ip[$1]}:8333/$3"
}
sw_ready() { docker exec "bos-ha-sw-$1" wget -qO- http://127.0.0.1:9333/cluster/status; }
sw_up a; sw_up b
wait_for 90 "a's SeaweedFS not ready" sw_ready a
wait_for 90 "b's SeaweedFS not ready" sw_ready b
sync_up a b; sync_up b a
wait_for 60 "no bucket on a" s3 a PUT recordings
s3 a PUT recordings/from-a "written on a" >/dev/null
wait_for 60 "a's object not copied to b" sh -c "[ \"\$(curl -fsS --aws-sigv4 aws:amz:us-east-1:s3 --user $(cat "$work/s3_ak"):$(cat "$work/s3_sk") http://${ip[b]}:8333/recordings/from-a)\" = 'written on a' ]"
s3 b PUT recordings/from-b "written on b" >/dev/null
wait_for 60 "b's object not copied to a" sh -c "[ \"\$(curl -fsS --aws-sigv4 aws:amz:us-east-1:s3 --user $(cat "$work/s3_ak"):$(cat "$work/s3_sk") http://${ip[a]}:8333/recordings/from-b)\" = 'written on b' ]"
measured "SeaweedFS: an object written on a is read on b, and the other way round"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://${ip[a]}:8888/buckets/recordings/from-a")
[ "$code" = 401 ] || fail "a's filer answered $code to an unsigned read"
measured "a's filer refuses an unsigned read (HTTP $code); its gRPC is mutual TLS"
docker stop bos-ha-sw-a bos-ha-sync-a >/dev/null
s3 b PUT recordings/while-a-down "written while a was down" >/dev/null || fail "b's S3 refused a write with a down"
docker start bos-ha-sw-a >/dev/null
wait_for 90 "a's SeaweedFS not ready again" sw_ready a
docker start bos-ha-sync-a >/dev/null
start=$(date +%s)
wait_for 120 "what b wrote while a was down did not reach a" sh -c "[ \"\$(curl -fsS --aws-sigv4 aws:amz:us-east-1:s3 --user $(cat "$work/s3_ak"):$(cat "$work/s3_sk") http://${ip[a]}:8333/recordings/while-a-down)\" = 'written while a was down' ]"
measured "a's SeaweedFS stopped: b's S3 kept accepting writes; a back, it had them $(( $(date +%s) - start )) s later"
log "drill passed"
