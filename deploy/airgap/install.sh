#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Installs a BastionOS air-gapped bundle on a host without Internet access.
# See README.md next to this script.
#
#   ./install.sh verify --pubkey release.pub   check checksums and signature
#   ./install.sh load   --pubkey release.pub   verify, then load the images
#                                              into the local Docker
#   ./install.sh push   --pubkey release.pub REGISTRY
#                                              verify, load, then push the
#                                              images to a private registry
#
# --unsigned instead of --pubkey accepts a bundle checked by its checksums
# only (a test bundle): the checksums then prove nothing about its origin.
set -eu

usage() { sed -n 2,14p "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -ge 1 ] || usage
cmd=$1
shift
pubkey= unsigned= registry=
while [ $# -gt 0 ]; do
  case $1 in
    --pubkey) [ $# -ge 2 ] || usage; pubkey=$2; shift 2 ;;
    --unsigned) unsigned=1; shift ;;
    -*) usage ;;
    *) [ -z "$registry" ] || usage; registry=$1; shift ;;
  esac
done
case $cmd in
  verify|load) [ -z "$registry" ] || usage ;;
  push) [ -n "$registry" ] || usage ;;
  *) usage ;;
esac
dir="$(cd "$(dirname "$0")" && pwd)"
cd "$dir"
version=$(cat VERSION)

verify() {
  if [ -n "$pubkey" ]; then
    [ -s SHA256SUMS.sig ] || { echo "this bundle is not signed: SHA256SUMS.sig is missing" >&2; exit 1; }
    openssl pkeyutl -verify -pubin -inkey "$pubkey" -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig >/dev/null || {
      echo "the signature of SHA256SUMS does not match $pubkey: do not install this bundle" >&2; exit 1; }
  elif [ -z "$unsigned" ]; then
    echo "give the release public key with --pubkey (or --unsigned for a test bundle)" >&2; exit 2
  else
    echo "warning: signature not checked (--unsigned)" >&2
  fi
  # Every file is listed and matches; a file added to the bundle is
  # refused, except the installation's own: its secrets, its connector
  # token and its .env.
  sha256sum --quiet -c SHA256SUMS || { echo "a file of the bundle does not match SHA256SUMS" >&2; exit 1; }
  listed=$(sed 's/^[0-9a-f]\{64\}  //' SHA256SUMS | LC_ALL=C sort)
  present=$(find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig ! -path './deploy/compose/.secrets/*' \
    ! -path ./deploy/connector/connector_token ! -name .env | sed 's|^\./||' | LC_ALL=C sort)
  [ "$listed" = "$present" ] || { echo "the bundle has files that SHA256SUMS does not list" >&2; exit 1; }
  echo "bundle $version verified"
}

load() {
  gzip -dc images.tar.gz | docker load -q >/dev/null
  while read -r ref _; do
    docker image inspect "$ref" >/dev/null 2>&1 || { echo "image $ref missing after the load" >&2; exit 1; }
  done < images.txt
  echo "$(wc -l < images.txt | tr -d ' ') images loaded"
}

push() {
  # BastionOS images under the names the Helm chart and Compose expect:
  # REGISTRY/bastionos-<service>:<version> (global.imageRegistry) and
  # REGISTRY/bastionos/<service>:<version> (BASTION_REGISTRY).
  while read -r ref _; do
    case $ref in
      bastionos/*) targets="$registry/bastionos-${ref#bastionos/} $registry/$ref" ;;
      *) targets="$registry/$ref" ;;
    esac
    for t in $targets; do
      docker tag "$ref" "$t"
      docker push -q "$t" >/dev/null
      echo "pushed $t"
    done
  done < images.txt
  cat <<MSG

Helm:    helm install bastionos ./deploy/helm/bastionos --set global.imageRegistry=$registry --set controlplane.updateCheck.enabled=false ...
Compose: BASTION_REGISTRY=$registry/bastionos BASTION_VERSION=$version BASTION_UPDATE_CHECK=false docker compose ...
MSG
}

verify
case $cmd in
  load) load ;;
  push) load; push ;;
esac
if [ "$cmd" = load ]; then
  cat <<MSG

Start the stack with the bundle's files:
  ./scripts/dev-secrets.sh
  BASTION_VERSION=$version BASTION_UPDATE_CHECK=false docker compose -f deploy/compose/compose.yaml up -d --no-build --pull never --wait
MSG
fi
