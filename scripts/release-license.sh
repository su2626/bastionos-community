#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 Lefeuvre IT Systems
# release-license.sh X.Y.Z [YYYY-MM-DD]: sets the parameters of the Business
# Source License for version X.Y.Z (ADR-0112): Licensed Work "BastionOS
# Community X.Y.Z", and Change Date four years after its release date (the
# CHANGELOG's section of X.Y.Z, or the date given). Each version has its own
# Change Date; scripts/release-check.sh checks them before the tag.
set -euo pipefail
cd "$(dirname "$0")/.."
v=${1:?usage: $0 X.Y.Z [YYYY-MM-DD]}
date=${2:-$(sed -n "s/^## \[$(printf '%s' "$v" | sed 's/\./\\./g')\] - \([0-9-]*\)$/\1/p" CHANGELOG.md)}
printf '%s\n' "$date" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' || { echo "no release date for $v (CHANGELOG.md or argument)" >&2; exit 1; }
y=${date%%-*}
change="$((y + 4))-${date#*-}"
sed -i -e "s/^Licensed Work: .*/Licensed Work:        BastionOS Community $v/" \
  -e "s/^Change Date: .*/Change Date:          $change/" LICENSE
echo "LICENSE: BastionOS Community $v, Change Date $change"
