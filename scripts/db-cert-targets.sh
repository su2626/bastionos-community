#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Throwaway PostgreSQL 17 and MySQL 8.4 that sign in a user by client
# certificate only, of one organization only, and a Valkey 8.1 that wants
# a client certificate and a password (ADR-0090), for the database
# gateway's tests and for trying it by hand:
#
#   ./scripts/db-cert-targets.sh <dir> [env-file]
#
# <dir> gets a test authority (ca.crt, ca.key) that signs both the servers'
# certificates (for localhost and 127.0.0.1) and the clients'. Each server
# trusts it for clients, and has the user bastion_cert:
#   - PostgreSQL: `hostssl all bastion_cert all cert clientname=DN
#     map=bastionos` in pg_hba.conf, the map in pg_ident.conf taking only
#     the subjects of the organization $org (the serialNumber, PT-07);
#   - MySQL: no password, REQUIRE SUBJECT
#     '/O=BastionOS/CN=bastion_cert/serialNumber=<org>';
#   - Valkey: TLS only, tls-auth-clients yes, the ACL user bastion_cert
#     with the password in BASTION_TEST_CERT_REDIS_PASSWORD.
# The lines BASTION_TEST_CERT_* (addresses, authority and the containers'
# names) are appended to env-file (default: stdout). Remove the containers
# with `docker rm -f` on the names given.
set -euo pipefail

dir=${1:?usage: db-cert-targets.sh <dir> [env-file]}
out=${2:-/dev/stdout}
mkdir -p "$dir"
cd "$dir"

# The authority and the servers' certificate.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/O=BastionOS tests/CN=Database client test authority" \
  -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile server.ext -out server.crt 2>/dev/null
rm -f server.csr server.ext ca.srl
# The organization the servers trust: certtest.Org.
org=01a20055-0000-7000-8000-00000000a0a0
cat > pg_hba.conf <<'EOF'
local all all trust
hostssl all bastion_cert all cert clientname=DN map=bastionos
host all all all scram-sha-256
EOF
printf 'bastionos "/^serialNumber=%s,CN=([^,]+),O=BastionOS$" \\1\n' "$org" > pg_ident.conf
chmod 0644 ca.crt server.crt server.key pg_hba.conf pg_ident.conf

pw="$(openssl rand -hex 24)"
suffix="${GITHUB_RUN_ID:-local}-${RANDOM}"
pg="pg-cert-$suffix"
my="mysql-cert-$suffix"
vk="valkey-cert-$suffix"
vkpw="$(openssl rand -hex 24)"
# On a failure, nothing is left behind.
ok=false
trap '[ "$ok" = true ] || docker rm -f "$pg" "$my" "$vk" >/dev/null 2>&1 || true' EXIT

# The servers copy their files to where they own them: they refuse a key
# others can read.
docker run -d --name "$pg" -p 127.0.0.1::5432 -e POSTGRES_PASSWORD="$pw" -v "$PWD:/certs:ro" --entrypoint sh \
  postgres:17-alpine@sha256:a77aa70e641402a21411b92b721c58d10f23b50ae5fdd2333efd22d166e1e5f7 -c '
    mkdir -p /etc/pgcerts && cp /certs/ca.crt /certs/server.crt /certs/server.key /certs/pg_hba.conf /certs/pg_ident.conf /etc/pgcerts/ &&
    chown -R postgres /etc/pgcerts && chmod 0600 /etc/pgcerts/server.key &&
    exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/etc/pgcerts/server.crt -c ssl_key_file=/etc/pgcerts/server.key \
      -c ssl_ca_file=/etc/pgcerts/ca.crt -c hba_file=/etc/pgcerts/pg_hba.conf -c ident_file=/etc/pgcerts/pg_ident.conf' >/dev/null
docker run -d --name "$my" -p 127.0.0.1::3306 -e MYSQL_ROOT_PASSWORD="$pw" -v "$PWD:/certs:ro" --entrypoint sh \
  mysql:8.4@sha256:a81d043930e51745522bd5c430961cf8286f0a23f0a9a2a6e0108f7ea71b0902 -c '
    mkdir -p /etc/mycerts && cp /certs/ca.crt /certs/server.crt /certs/server.key /etc/mycerts/ &&
    chown -R mysql /etc/mycerts && chmod 0600 /etc/mycerts/server.key &&
    exec docker-entrypoint.sh mysqld --ssl-ca=/etc/mycerts/ca.crt --ssl-cert=/etc/mycerts/server.crt --ssl-key=/etc/mycerts/server.key' >/dev/null

docker run -d --name "$vk" -p 127.0.0.1::6379 -v "$PWD:/certs:ro" \
  valkey/valkey:8.1@sha256:5032c4dd7abe08d6fd9382054608183e2bf1f7e3895ef619b8784698454325f7 \
  valkey-server --port 0 --tls-port 6379 --tls-cert-file /certs/server.crt --tls-key-file /certs/server.key \
  --tls-ca-cert-file /certs/ca.crt --tls-auth-clients yes --requirepass "$pw" \
  --user bastion_cert on ">$vkpw" '~*' '+@read' '+ping' '+hello' '+client' '+acl|whoami' >/dev/null

ready=false
for _ in $(seq 120); do
  if docker exec "$pg" psql -U postgres -tAc 'SELECT 1' >/dev/null 2>&1 \
    && docker exec "$my" mysql --protocol=tcp -uroot -p"$pw" -e 'SELECT 1' >/dev/null 2>&1 \
    && docker logs "$vk" 2>&1 | grep -q 'Ready to accept connections'; then
    ready=true
    break
  fi
  sleep 1
done
if [ "$ready" != true ]; then
  docker logs "$pg" 2>&1 | tail -20
  docker logs "$my" 2>&1 | tail -20
  docker logs "$vk" 2>&1 | tail -20
  exit 1
fi
docker exec "$pg" psql -U postgres -qc 'CREATE ROLE bastion_cert LOGIN' >/dev/null
docker exec "$my" mysql --protocol=tcp -uroot -p"$pw" -e \
  "CREATE USER 'bastion_cert'@'%' IDENTIFIED BY '' REQUIRE SUBJECT '/O=BastionOS/CN=bastion_cert/serialNumber=$org'; GRANT SELECT ON *.* TO 'bastion_cert'@'%';" 2>/dev/null

pgport="$(docker port "$pg" 5432/tcp | head -1 | sed 's/.*://')"
myport="$(docker port "$my" 3306/tcp | head -1 | sed 's/.*://')"
vkport="$(docker port "$vk" 6379/tcp | head -1 | sed 's/.*://')"
{
  echo "BASTION_TEST_CERT_CA_CERT=$PWD/ca.crt"
  echo "BASTION_TEST_CERT_CA_KEY=$PWD/ca.key"
  echo "BASTION_TEST_CERT_PG_ADDR=localhost:$pgport"
  echo "BASTION_TEST_CERT_MYSQL_ADDR=localhost:$myport"
  echo "BASTION_TEST_CERT_PG_CONTAINER=$pg"
  echo "BASTION_TEST_CERT_MYSQL_CONTAINER=$my"
  echo "BASTION_TEST_CERT_REDIS_ADDR=localhost:$vkport"
  echo "BASTION_TEST_CERT_REDIS_PASSWORD=$vkpw"
  echo "BASTION_TEST_CERT_REDIS_CONTAINER=$vk"
} >> "$out"
ok=true
