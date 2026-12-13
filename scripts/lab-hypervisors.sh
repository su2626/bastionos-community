#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Starts the simulated hypervisors of the test lab
# (deploy/compose/compose.lab-hypervisors.yaml) beside a running Compose
# stack, checks that each answers, and prints what to enter in the console
# (Assets > import from Proxmox or VMware). Development and tests only.
#
#   scripts/lab-hypervisors.sh          # build, start, check, print
#   scripts/lab-hypervisors.sh --down   # stop and remove them
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
compose="$root/deploy/compose"
files="-f $compose/compose.yaml -f $compose/compose.lab-hypervisors.yaml"
services="proxmox-sim vcenter-sim esxi-sim"
token="${BASTION_LAB_PVE_TOKEN:-bastionos@pve!import=lab-secret}"
password="${BASTION_LAB_VSPHERE_PASSWORD:-lab-secret}"

# shellcheck disable=SC2086
if [ "${1:-}" = "--down" ]; then
  docker compose $files rm --stop --force $services
  exit 0
fi

# shellcheck disable=SC2086
docker compose $files up -d --build $services

wait_for() { # name url
  i=0
  until curl -sk -o /dev/null "$2"; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || { echo "$1 does not answer at $2" >&2; exit 1; }
    sleep 1
  done
}
wait_for proxmox-sim "https://127.0.0.1:${BASTION_LAB_PVE_PORT:-18006}/api2/json/version"
wait_for vcenter-sim "https://127.0.0.1:${BASTION_LAB_VCENTER_PORT:-18443}/sdk"
wait_for esxi-sim "https://127.0.0.1:${BASTION_LAB_ESXI_PORT:-18444}/sdk"

# The Proxmox simulator answers with its machines only to its token.
n=$(curl -sk -H "Authorization: PVEAPIToken=$token" \
  "https://127.0.0.1:${BASTION_LAB_PVE_PORT:-18006}/api2/json/cluster/resources" | grep -o '"vmid"' | wc -l)
[ "$n" -gt 0 ] || { echo "proxmox-sim lists no machine" >&2; exit 1; }

fingerprint() { # port
  echo | openssl s_client -connect "127.0.0.1:$1" 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2
}

cat <<EOT

Simulated hypervisors started. In the console: Assets > import from Proxmox or VMware.

  Proxmox VE ($n guests, one of them a template, left out)
    address      https://proxmox-sim:8006
    token ID     ${token%%=*}
    secret       ${token#*=}
    certificate  $(fingerprint "${BASTION_LAB_PVE_PORT:-18006}")

  VMware vCenter
    address      https://vcenter-sim
    user         readonly
    password     $password
    certificate  $(fingerprint "${BASTION_LAB_VCENTER_PORT:-18443}")

  VMware ESXi
    address      https://esxi-sim
    user         root
    password     $password
    certificate  $(fingerprint "${BASTION_LAB_ESXI_PORT:-18444}")

The certificates are self-signed: accept them in the console after comparing
the fingerprints above. The vSphere machines have no address (no VMware
Tools in the simulator): type one before importing them.
Stop: scripts/lab-hypervisors.sh --down
EOT
