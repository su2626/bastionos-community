#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# The deployment bundle (build/docker/installer.Dockerfile, ADR-0095) holds
# every Compose file the `bastionos` CLI can put in COMPOSE_FILE, and its
# build context lets each of them in. No Docker needed.
set -euo pipefail
cd "$(dirname "$0")/.."
df=${BUNDLE_DOCKERFILE:-build/docker/installer.Dockerfile}
ig=build/docker/installer.Dockerfile.dockerignore
bad=0
for f in $(grep -o 'compose\.[a-z0-9-]*\.yaml' deploy/install/bastionos | sort -u); do
  grep -q "deploy/compose/$f " "$df" || { echo "FAIL: $f is used by deploy/install/bastionos but not copied by $df" >&2; bad=1; }
  grep -qx "!deploy/compose/$f" "$ig" || { echo "FAIL: $f is not let in by $ig" >&2; bad=1; }
done
[ "$bad" = 0 ] && echo "installer bundle: every Compose file of bastionos is in it"
exit "$bad"
