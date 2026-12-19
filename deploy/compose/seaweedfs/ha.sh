#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
#
# The bundled SeaweedFS of a full host in "everything included" (ADR-0146),
# and the synchronization of its recordings to the other full host.
#
#   ha.sh server   this host's SeaweedFS, as on a single host (S3 for the
#                  BastionOS services on the Compose network); its filer
#                  is published on BASTION_HA_ADDRESS (8888, 18888) for the
#                  other host's synchronization only;
#   ha.sh sync     what is written here is copied to the other host
#                  (BASTION_HA_STORAGE_PEER); the other host runs the same
#                  in its direction, so both hold every recording and each
#                  host's S3 accepts writes while the other is down; the
#                  copy catches up when it is back.
#
# The filer's gRPC is mutual TLS with the installation's internal CA (each
# host's certificate, ha-node.pem); its HTTP and the volume servers need a
# token signed with keys derived from .secrets/ha_seaweed_jwt_key.
set -eu
addr=${BASTION_HA_ADDRESS:?BASTION_HA_ADDRESS: the address of this host}
seed=$(cat /run/secrets/ha_seaweed_jwt_key)
derive() { printf '%s:%s' "$1" "$seed" | sha256sum | cut -d' ' -f1; }

umask 022
{
  printf '[jwt.signing]\nkey = "%s"\n\n' "$(derive volume-write)"
  printf '[jwt.signing.read]\nkey = "%s"\n\n' "$(derive volume-read)"
  printf '[jwt.filer_signing]\nkey = "%s"\n\n' "$(derive filer-write)"
  printf '[jwt.filer_signing.read]\nkey = "%s"\n\n' "$(derive filer-read)"
  printf '[grpc]\nca = "/run/secrets/internal_ca"\n\n'
  for c in master volume filer client s3; do
    printf '[grpc.%s]\ncert = "/run/secrets/ha_node_cert"\nkey = "/run/secrets/ha_node_key"\n\n' "$c"
  done
} > /tmp/security.toml
chmod 640 /tmp/security.toml
chown root:seaweed /tmp/security.toml
ln -sf /tmp/security.toml /etc/seaweedfs/security.toml

case "${1:-}" in
  server)
    # As compose.yaml's seaweedfs: the S3 identity from the secret files.
    umask 077
    rm -f /tmp/s3.json
    printf '{"identities":[{"name":"bastionos","credentials":[{"accessKey":"%s","secretKey":"%s"}],"actions":["Read","Write","List","Tagging","Admin"]}]}' \
      "$(cat /run/secrets/s3_access_key)" "$(cat /run/secrets/s3_secret_key)" > /tmp/s3.json
    chown seaweed:seaweed /tmp/s3.json
    exec /entrypoint.sh server -dir=/data -s3 -s3.port=8333 -s3.config=/tmp/s3.json -volume.max=8
    ;;
  sync)
    peer=${BASTION_HA_STORAGE_PEER:?BASTION_HA_STORAGE_PEER: the address of the other full host}
    # Through the filers only (filerProxy): the volume servers stay on
    # each host's Compose network.
    exec /entrypoint.sh filer.sync -a "$addr:8888" -b "$peer:8888" \
      -a.filerProxy -b.filerProxy -isActivePassive
    ;;
  *) echo "usage: ha.sh server|sync" >&2; exit 2 ;;
esac
