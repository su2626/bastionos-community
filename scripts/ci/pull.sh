#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# pull.sh <image...>: makes each image present on the runner's Docker
# daemon. An image already there is not downloaded again (images are
# pinned by digest: the same reference is the same content); a missing
# one is pulled with retry.sh. The runner hygiene (runner-hygiene.sh)
# keeps tagged and pinned images, so a large image such as SQL Server is
# downloaded once per runner, not once per job.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
for img in "$@"; do
  if docker image inspect "$img" >/dev/null 2>&1; then
    echo "present: $img"
    continue
  fi
  "$here/retry.sh" docker pull -q "$img"
done
