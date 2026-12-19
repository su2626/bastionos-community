#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
#
# etcd of a highly available installation (ADR-0146): the member of this
# host, over TLS with client certificates of the installation's internal
# CA. The first host starts a cluster of one; a host that joins adds
# itself to the cluster through BASTION_HA_ETCD_JOIN (a member's client
# URL) before its first start. Its data directory then holds the rest.
set -eu
node=${BASTION_NODE:?BASTION_NODE: the name of this host}
addr=${BASTION_HA_ADDRESS:?BASTION_HA_ADDRESS: the address of this host}
data=${BASTION_HA_ETCD_DATA:-/var/lib/etcd}
cert=${BASTION_HA_TLS_CERT:-/run/secrets/ha_node_cert}
key=${BASTION_HA_TLS_KEY:-/run/secrets/ha_node_key}
ca=${BASTION_HA_TLS_CA:-/run/secrets/internal_ca}
peer="https://$addr:2380"
client="https://$addr:2379"

ctl() {
  etcdctl --endpoints="$BASTION_HA_ETCD_JOIN" --cacert="$ca" --cert="$cert" --key="$key" --dial-timeout=5s "$@"
}

state=new
cluster="$node=$peer"
if [ ! -d "$data/member" ] && [ -n "${BASTION_HA_ETCD_JOIN:-}" ]; then
  # Joining: add this host, then start with the members the cluster
  # lists. Until this member starts, a cluster of two has no quorum: the
  # list is read without one (serializable).
  if ! ctl member list -w simple --consistency=s | grep -q ", $peer,"; then
    tries=0
    until ctl member add "$node" --peer-urls="$peer" >/dev/null; do
      tries=$((tries + 1))
      [ "$tries" -lt 30 ] || { echo "bastionos-etcd: cannot join through $BASTION_HA_ETCD_JOIN" >&2; exit 1; }
      sleep 5
    done
  fi
  # "<id>, <status>, <name>, <peer urls>, <client urls>, <learner>": a
  # member not started yet has no name; it is this host.
  cluster=$(ctl member list -w simple --consistency=s | awk -F', ' -v me="$node" -v p="$peer" '
    { name = ($3 == "" && $4 == p) ? me : $3; if (name != "") printf "%s%s=%s", sep, name, $4; sep = "," }')
  state=existing
fi

exec etcd --name "$node" --data-dir "$data" \
  --listen-peer-urls "$peer" --initial-advertise-peer-urls "$peer" \
  --listen-client-urls "$client,https://127.0.0.1:2379" --advertise-client-urls "$client" \
  --initial-cluster "$cluster" --initial-cluster-state "$state" --initial-cluster-token bastionos \
  --client-cert-auth --trusted-ca-file "$ca" --cert-file "$cert" --key-file "$key" \
  --peer-client-cert-auth --peer-trusted-ca-file "$ca" --peer-cert-file "$cert" --peer-key-file "$key" \
  --auto-compaction-retention 1 --quota-backend-bytes 1073741824 --log-level warn
