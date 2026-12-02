#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 Lefeuvre IT Systems
# public-snapshot.sh CORE_DIR REF OUT_DIR [PUBLIC_CLONE]: prepares, WITHOUT
# publishing anything, the repository bastionos-community from the core at
# REF (a tag, vX.Y.Z): one commit per version, with no history of the
# private repository (the history of the
# private repository keeps two throwaway development passwords and
# web/node_modules of 2026-11-17), the CI on GitHub-hosted runners (the
# self-hosted runners stay attached to the private repository only), and
# checks that nothing private is in it. Publishing is a separate step,
# done by the job "Community snapshot" of ci.yml (docs/deployment/RELEASING.md).
#
# Without PUBLIC_CLONE the result is a new repository with one root commit.
# With PUBLIC_CLONE (a clone of bastionos-community), the new version is
# committed on top of its history: one commit per published version.
set -euo pipefail
core=${1:?usage: $0 CORE_DIR REF OUT_DIR [PUBLIC_CLONE]}; ref=${2:?}; out=${3:?}; base=${4:-}
[ -z "$base" ] || [ -d "$base/.git" ] || { echo "$base is not a git clone" >&2; exit 1; }
base=${base:+$(cd "$base" && pwd)}
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
mkdir -p "$out"
git -C "$core" archive --format=tar "$ref" | tar -x -C "$out"
cd "$out"

# CI: GitHub-hosted runners (free for public repositories). A pull request
# from a fork never reaches a machine of ours.
for f in .github/workflows/*.yml; do
  sed -i -E 's/runs-on: \[self-hosted, bastionos-local\]/runs-on: ubuntu-latest/' "$f"
done
# Dependencies are updated in the private repository: no Dependabot pull
# requests in the copy.
rm -f .github/dependabot.yml

# The development license root (ADR-0081) stays in the private repository,
# for our tests: its key is derived from a public label. The copy keeps the
# stubs of dev.go and dev_off.go, which trust no development root, so a
# build with -tags devlicense does not compile there.
rm -f libs/go/license/dev_on.go libs/go/license/dev_on_test.go \
  libs/go/license/dev_off_test.go libs/go/license/testdata/dev-registry.json
grep -rlE '^//go:build .*devlicense' --include='*.go' . | grep -v '^./libs/go/license/dev_off.go$' | xargs -r rm -f
# The Compose override that swaps in a development control plane for the
# SSH end-to-end test: without the development root it has no use.
rm -f deploy/compose/compose.e2e-devlicense.yaml
# Tooling of the private repository: the paths of scripts/snapshot-drop.txt
# are left out of the copy, and the terms of scripts/snapshot-terms.txt must
# not appear in it. Both lists stay in the private repository.
mapfile -t drop < <(grep -vE '^(#|$)' scripts/snapshot-drop.txt)
terms=$(grep -vE '^(#|$)' scripts/snapshot-terms.txt | paste -sd'|' -)
(shopt -s nullglob dotglob; for p in "${drop[@]}"; do rm -rf -- $p; done)
rm -f scripts/snapshot-drop.txt scripts/snapshot-terms.txt

fail=0
check() { if eval "$2" >/dev/null 2>&1; then echo "FAIL: $1" >&2; fail=1; else echo "ok:   $1"; fi; }
check "no self-hosted runner"                   "grep -rn 'self-hosted' .github"
check "no node_modules"                         "test -e web/node_modules"
check "no development secrets"                  "ls deploy/compose/.secrets/* 2>/dev/null | grep -v README"
check "no private key"                          "grep -rIlE -- '-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----' . | grep -vE '_test\.go$|\.test\.tsx?$|SecretForm\.tsx|AuditExport\.tsx'"
check "no token of a known service"             "grep -rIEn 'ghp_[A-Za-z0-9]{30}|github_pat_[A-Za-z0-9_]{30}|sk_live_[A-Za-z0-9]{10}|xox[bp]-[0-9]|hvs\.[A-Za-z0-9]{20}|AKIA[0-9A-Z]{16}' . | grep -v AKIAIOSFODNN7EXAMPLE"
check "no Enterprise implementation module"     "ls -d services/site-connector services/access-relay services/relay-entry services/db-gateway/internal/mssql services/db-gateway/internal/oracle services/controlplane/internal/sso/oidc* 2>/dev/null | grep ."
check "no OIDC/SAML/go-ora dependency"          "grep -rlE 'coreos/go-oidc|russellhaering/gosaml2|goxmldsig|sijms/go-ora|golang.org/x/oauth2 ' --include=go.mod ."
check "no development license root"            "grep -rlE '^//go:build devlicense|publicly known, development images only|bastionos development key' --include='*.go' . || test -e libs/go/license/testdata/dev-registry.json"
check "no development Compose override"        "test -e deploy/compose/compose.e2e-devlicense.yaml"
check "LICENSE is the BSL 1.1"                   "! grep -q '^Business Source License 1.1' LICENSE"
check "every source file has its SPDX header"   "! (git init -q . && git add -A && ./scripts/license-headers.sh --check; rc=\$?; rm -rf .git; exit \$rc)"
check "no path of scripts/snapshot-drop.txt"    "(shopt -s nullglob dotglob; for p in \"\${drop[@]}\"; do ls -d -- \$p; done) | grep ."
check "no term of scripts/snapshot-terms.txt"    "grep -rIinE \"\$terms\" ."
check "no 'open source' claim"                   "grep -rIinE 'open[- ]source (project|edition|software|version)' README.md docs web/src | grep -viE 'not (an )?open source|never \"?open source'"

[ "$fail" = 0 ] || { echo "the snapshot is not clean: nothing to publish" >&2; exit 1; }
v=${ref#v}
if [ -n "$base" ]; then
  mv "$base/.git" .git
else
  git init -q -b main .
fi
git add -A
if git rev-parse -q --verify HEAD >/dev/null && git diff --cached --quiet; then
  echo "nothing changed since $(git log -1 --format=%s)"; exit 0
fi
GIT_AUTHOR_NAME="BastionOS" GIT_AUTHOR_EMAIL="contact@bastion-os.com" \
GIT_COMMITTER_NAME="BastionOS" GIT_COMMITTER_EMAIL="contact@bastion-os.com" \
  git commit -q -m "BastionOS Community $v"
echo "ready in $out (not published): $(git rev-parse --short HEAD)"
