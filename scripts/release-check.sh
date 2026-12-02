#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 Lefeuvre IT Systems
# release-check.sh X.Y.Z: checks that version X.Y.Z can be tagged: the Helm
# chart names it (version and appVersion) and CHANGELOG.md has its section
# "## [X.Y.Z] - YYYY-MM-DD", and the installer's BASTION_LATEST names it
# unless it is a pre-release, and LICENSE names it with its Change Date,
# four years after the CHANGELOG's date (ADR-0112;
# docs/deployment/RELEASING.md).
# release-check.sh --notes X.Y.Z: prints that section's body, for the
# GitHub release.
set -euo pipefail
cd "$(dirname "$0")/.."

notes=
if [ "${1:-}" = --notes ]; then notes=1; shift; fi
v=${1:-}
[ $# -eq 1 ] || { echo "usage: $0 [--notes] X.Y.Z" >&2; exit 2; }
printf '%s\n' "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' || { echo "not a version: $v" >&2; exit 1; }

# The section: from its heading to the next "## [" heading, both excluded.
section=$(awk -v v="$v" '
  index($0, "## [" v "] - ") == 1 { on = 1; next }
  on && /^## \[/ { exit }
  on { print }
' CHANGELOG.md)
if [ -n "$notes" ]; then
  [ -n "$section" ] || { echo "CHANGELOG.md has no section for $v" >&2; exit 1; }
  printf '%s\n' "$section" | sed -e '/./,$!d'
  exit 0
fi

fail=0
grep -Eq "^## \[$(printf '%s' "$v" | sed 's/\./\\./g')\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" CHANGELOG.md ||
  { echo "CHANGELOG.md: no heading \"## [$v] - YYYY-MM-DD\"" >&2; fail=1; }
[ -n "$(printf '%s' "$section" | tr -d '[:space:]')" ] || { echo "CHANGELOG.md: the section of $v is empty" >&2; fail=1; }
chart=deploy/helm/bastionos/Chart.yaml
cv=$(sed -n 's/^version: *"\{0,1\}\([^"]*\)"\{0,1\} *$/\1/p' "$chart")
av=$(sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\} *$/\1/p' "$chart")
[ "$cv" = "$v" ] || { echo "$chart: version $cv, tag $v" >&2; fail=1; }
[ "$av" = "$v" ] || { echo "$chart: appVersion $av, tag $v" >&2; fail=1; }
# The installer's default moves to each version, pre-releases excepted.
case $v in
  *-*) ;;
  *) lv=$(sed -n 's/^BASTION_LATEST=//p' deploy/install/install.sh)
     [ "$lv" = "$v" ] || { echo "deploy/install/install.sh: BASTION_LATEST=$lv, tag $v" >&2; fail=1; } ;;
esac
# The Business Source License names each version and its Change Date: four
# years after its release date (ADR-0112). scripts/release-license.sh sets
# both.
date=$(sed -n "s/^## \[$(printf '%s' "$v" | sed 's/\./\\./g')\] - \([0-9-]*\)$/\1/p" CHANGELOG.md)
lw=$(sed -n 's/^Licensed Work: *//p' LICENSE)
cd_=$(sed -n 's/^Change Date: *//p' LICENSE)
[ "$lw" = "BastionOS Community $v" ] || { echo "LICENSE: Licensed Work \"$lw\", tag $v (scripts/release-license.sh)" >&2; fail=1; }
if [ -n "$date" ]; then
  want="$(( ${date%%-*} + 4 ))-${date#*-}"
  [ "$cd_" = "$want" ] || { echo "LICENSE: Change Date $cd_, want $want, four years after $date (scripts/release-license.sh)" >&2; fail=1; }
fi
[ "$fail" = 0 ] && echo "version $v: chart, changelog and license agree"
exit "$fail"
