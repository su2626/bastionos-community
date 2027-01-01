#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
#
# PostgreSQL of a highly available installation (ADR-0146), run by
# Patroni, which elects the primary in etcd. Every connection between
# hosts is TLS with the installation's internal CA; the primary waits for
# the replica's acknowledgement while one is connected (synchronous mode),
# so a failover loses no committed transaction.
#
# The first host's data directory, from the single host's PostgreSQL,
# becomes the cluster's: the replication role is added once, before
# Patroni starts it. Another host starts empty and copies the primary.
# Data that Patroni already ran is never taken over again: it may be behind
# the other host's, and PostgreSQL started on its own would wait for a
# standby that cannot reach it.
set -eu

if [ "${1:-}" = post-bootstrap ]; then
  # A cluster started from nothing: the database BastionOS uses.
  exec psql "$2" -v ON_ERROR_STOP=1 -qc "CREATE DATABASE bastionos"
fi

node=${BASTION_NODE:?BASTION_NODE: the name of this host}
addr=${BASTION_HA_ADDRESS:?BASTION_HA_ADDRESS: the address of this host}
etcd=${BASTION_HA_ETCD_HOSTS:?BASTION_HA_ETCD_HOSTS: the etcd members, host:2379,...}
data=${PGDATA:-/var/lib/postgresql/data}
cert=${BASTION_HA_TLS_CERT:-/run/secrets/ha_node_cert}
key=${BASTION_HA_TLS_KEY:-/run/secrets/ha_node_key}
ca=${BASTION_HA_TLS_CA:-/run/secrets/internal_ca}
superuser=${POSTGRES_USER:-bastionos}
super_pw=$(cat "${POSTGRES_PASSWORD_FILE:-/run/secrets/postgres_password}")
repl_pw=$(cat "${BASTION_HA_REPLICATION_PASSWORD_FILE:-/run/secrets/ha_replication_password}")
rest_pw=$(cat "${BASTION_HA_PATRONI_PASSWORD_FILE:-/run/secrets/ha_patroni_password}")
run=${BASTION_HA_RUN:-/tmp/bastionos-ha}
mkdir -p "$run"
chmod 700 "$run"

# PostgreSQL wants its data directory and key its owner's alone (a new
# volume takes the image's directory, open to all).
mkdir -p "$data"
chmod 700 "$data"
# PostgreSQL wants its key readable by its owner only.
install -m 600 "$key" "$run/node.key"

# Patroni keeps its configuration in the data directory: a cluster made
# from nothing has it, and not the mark of a data directory taken over.
if [ -e "$data/patroni.dynamic.json" ] && [ ! -e "$data/bastionos-ha" ]; then
  : > "$data/bastionos-ha"
fi

if [ -s "$data/PG_VERSION" ] && [ ! -e "$data/bastionos-ha" ]; then
  echo "bastionos-patroni: taking over the data directory of the single host"
  sock="$run/socket"
  mkdir -p "$sock"
  pg_ctl -D "$data" -o "-c listen_addresses='' -c unix_socket_directories='$sock'" -w start >/dev/null
  # The password travels in a variable, never on a command line.
  PGPASSWORD="$super_pw" REPL_PW="$repl_pw" psql -h "$sock" -U "$superuser" -d postgres -v ON_ERROR_STOP=1 -q <<'SQL'
\getenv repl_pw REPL_PW
SELECT format('CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD %L', :'repl_pw')
  WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'replicator') \gexec
SELECT format('ALTER ROLE replicator WITH REPLICATION LOGIN PASSWORD %L', :'repl_pw') \gexec
SQL
  pg_ctl -D "$data" -m fast -w stop >/dev/null
  : > "$data/bastionos-ha"
fi

# Values below come from the operator's settings and secret files: they
# are quoted as YAML strings (single quotes doubled).
q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/''/g")"; }

cat > "$run/patroni.yml" <<YAML
scope: bastionos
namespace: /bastionos/
name: $(q "$node")
log:
  level: WARNING
restapi:
  listen: $(q "$addr:8008")
  connect_address: $(q "$addr:8008")
  certfile: $(q "$cert")
  keyfile: $(q "$run/node.key")
  cafile: $(q "$ca")
  verify_client: required
  authentication:
    username: patroni
    password: $(q "$rest_pw")
ctl:
  certfile: $(q "$cert")
  keyfile: $(q "$run/node.key")
  cacert: $(q "$ca")
  insecure: false
etcd3:
  hosts: $(q "$etcd")
  protocol: https
  cacert: $(q "$ca")
  cert: $(q "$cert")
  key: $(q "$run/node.key")
bootstrap:
  dcs:
    ttl: 30
    loop_wait: 10
    retry_timeout: 10
    maximum_lag_on_failover: 1048576
    synchronous_mode: true
    synchronous_mode_strict: false
    postgresql:
      use_pg_rewind: true
      parameters:
        wal_level: replica
        wal_log_hints: 'on'
        hot_standby: 'on'
        max_wal_senders: 10
        max_replication_slots: 10
        password_encryption: scram-sha-256
        ssl: 'on'
        ssl_min_protocol_version: TLSv1.2
  initdb:
    - encoding: UTF8
    - auth: scram-sha-256
  post_bootstrap: /usr/local/bin/bastionos-patroni post-bootstrap
postgresql:
  listen: $(q "$addr:5432")
  connect_address: $(q "$addr:5432")
  data_dir: $(q "$data")
  bin_dir: /usr/local/bin
  pgpass: $(q "$run/pgpass")
  authentication:
    superuser:
      username: $(q "$superuser")
      password: $(q "$super_pw")
    replication:
      username: replicator
      password: $(q "$repl_pw")
      sslmode: verify-ca
      sslrootcert: $(q "$ca")
    rewind:
      username: $(q "$superuser")
      password: $(q "$super_pw")
      sslmode: verify-ca
      sslrootcert: $(q "$ca")
  parameters:
    ssl_cert_file: $(q "$cert")
    ssl_key_file: $(q "$run/node.key")
    ssl_ca_file: $(q "$ca")
    unix_socket_directories: $(q "$run")
  pg_hba:
    - local all all scram-sha-256
    - hostssl replication replicator 0.0.0.0/0 scram-sha-256
    - hostssl all all 0.0.0.0/0 scram-sha-256
    - host all all 0.0.0.0/0 reject
YAML
chmod 600 "$run/patroni.yml"
unset super_pw repl_pw rest_pw
exec /opt/patroni/bin/patroni "$run/patroni.yml"
