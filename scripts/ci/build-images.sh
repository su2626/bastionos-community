#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# build-images.sh [--missing]: builds the images the CI job "images"
# tests, tagged bastionos/<name>:dev, in the runner's Docker daemon (its
# layer cache makes a rebuild of unchanged code fast). A build that fails
# on the network (a mirror that closes the connection during apt-get) is
# tried again (retry.sh).
#
# With --missing, only the images that are no longer on the daemon are
# built again, with a warning: a step that needs them runs this first, so
# that an image removed from the runner during the job (2026-12-14:
# bastionos/installer:dev gone between the build and the air-gapped
# bundle) costs a rebuild, not the run.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
retry="$root/scripts/ci/retry.sh"
commit=${GITHUB_SHA:-$(git rev-parse HEAD)}
# The package steps run again each day (PACKAGES_DATE in the Dockerfiles).
packages_date=$(date -u +%F)
missing=
[ "${1:-}" != --missing ] || missing=1

build() {
  local name=$1; shift
  if [ -n "$missing" ]; then
    docker image inspect "bastionos/$name:dev" >/dev/null 2>&1 && return 0
    echo "::warning::bastionos/$name:dev is no longer on the runner: built again"
  fi
  "$retry" docker buildx build --load --build-arg PACKAGES_DATE="$packages_date" "$@" -t "bastionos/$name:dev" .
}

for s in controlplane ssh-gateway db-gateway; do
  build "$s" -f build/docker/go-service.Dockerfile \
    --build-arg SERVICE=$s --build-arg VERSION=0.0.0-ci --build-arg COMMIT="$commit"
done
build web -f build/docker/web.Dockerfile
# The isolated browsers of web sessions (ADR-0125).
build web-browser -f build/docker/web-browser.Dockerfile --build-arg VERSION=0.0.0-ci --build-arg COMMIT="$commit"
# Keepalived for the virtual IP of two hosts (ADR-0145).
build keepalived -f build/docker/keepalived.Dockerfile --build-arg VERSION=0.0.0-ci
# PostgreSQL under Patroni and etcd of "everything included" (ADR-0146).
build ha-node -f build/docker/ha-node.Dockerfile --build-arg VERSION=0.0.0-ci
# The deployment bundle of the bastionos command (ADR-0095).
build installer -f build/docker/installer.Dockerfile
