#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
#
# The bundled OpenBao as a member of the installation's cluster
# ("everything included", ADR-0146): integrated storage (raft) shared by
# the hosts listed in BASTION_HA_OPENBAO_PEERS (addresses), TLS with the
# internal CA, unsealed by the installation's static key as before
# (openbao.hcl). A new member joins the others by itself (retry_join).
#
# The single host's OpenBao becomes the first member as it is: its raft
# node keeps its ID ("openbao") and its address is rewritten once to the
# host's (peers.json, read at start).
set -eu
addr=${BASTION_HA_ADDRESS:?BASTION_HA_ADDRESS: the address of this host}
node=${BASTION_NODE:?BASTION_NODE: the name of this host}
peers=${BASTION_HA_OPENBAO_PEERS:?BASTION_HA_OPENBAO_PEERS: the addresses of the members}
data=/openbao/file
ca=/run/secrets/internal_ca
cert=/run/secrets/ha_node_cert
key=/run/secrets/ha_node_key
conf=/tmp/openbao-ha.hcl

if [ ! -s "$data/node-id" ]; then
  if [ -e "$data/raft/raft.db" ] || [ -e "$data/vault.db" ]; then
    # The single host's node, named in its old configuration.
    printf 'openbao' > "$data/node-id"
  else
    # A new member: there is no single host's address to rewrite, now or
    # at a later start.
    : > "$data/bastionos-ha"
    printf '%s' "$node" > "$data/node-id"
  fi
fi
id=$(cat "$data/node-id")
# Only the former single host's node is rewritten, once. peers.json
# replaces the whole membership: written on a member that joined, it makes
# that member a cluster of its own. The members that joined with 1.6.0 to
# 1.6.3 have no marker, so the node's ID decides as well.
if [ "$id" = openbao ] && [ -e "$data/vault.db" ] && [ ! -e "$data/bastionos-ha" ]; then
  # Its raft configuration still names 127.0.0.1:8201.
  mkdir -p "$data/raft"
  printf '[{"id": "%s", "address": "%s:8201", "non_voter": false}]\n' "$id" "$addr" > "$data/raft/peers.json"
  : > "$data/bastionos-ha"
fi

{
  printf 'storage "raft" {\n  path = "%s"\n' "$data"
  for p in $(printf '%s' "$peers" | tr ',' ' '); do
    [ "$p" = "$addr" ] && continue
    printf '  retry_join {\n    leader_api_addr = "https://%s:8200"\n    leader_ca_cert_file = "%s"\n' "$p" "$ca"
    printf '    leader_client_cert_file = "%s"\n    leader_client_key_file = "%s"\n  }\n' "$cert" "$key"
  done
  printf '}\n\n'
  printf 'listener "tcp" {\n  address = "%s:8200"\n  cluster_address = "%s:8201"\n' "$addr" "$addr"
  printf '  tls_cert_file = "%s"\n  tls_key_file = "%s"\n  tls_min_version = "tls12"\n' "$cert" "$key"
  # The witness runs no control plane: its version of BastionOS is read
  # with the health of its OpenBao, by the control planes of the others.
  case ${BASTION_VERSION:-} in
    ''|*[!A-Za-z0-9._+-]*) ;;
    *) printf '  custom_response_headers {\n    "default" = { "X-BastionOS-Version" = ["%s"] }\n  }\n' "$BASTION_VERSION" ;;
  esac
  printf '}\n\n'
  printf 'seal "static" {\n  current_key_id = "compose-1"\n  current_key = "file:///run/secrets/openbao_unseal_key"\n}\n\n'
  printf 'api_addr = "https://%s:8200"\ncluster_addr = "https://%s:8201"\n' "$addr" "$addr"
  printf 'disable_mlock = true\nui = false\n'
} > "$conf"

exec bao server -config="$conf"
