#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# community-releases.sh: gives every version tag of su2626/bastionos-community
# its GitHub release, so the repository page lists the versions. Notes come
# from the version's section of CHANGELOG.md (scripts/release-check.sh
# --notes), with relative links made absolute and the install commands
# added. A tag that has a release already is left alone; pre-releases and
# tags without a CHANGELOG section are skipped. The highest version is
# marked latest.
#
# Environment: PUSH_TOKEN, a token that writes Contents of the repository
# (secret COMMUNITY_PUSH_TOKEN); COMMUNITY_REPO, default
# su2626/bastionos-community; GITHUB_API_URL, default https://api.github.com.
# The token goes to curl on stdin, never on its command line.
set -euo pipefail

repo="${COMMUNITY_REPO:-su2626/bastionos-community}"
api="${GITHUB_API_URL:-https://api.github.com}/repos/$repo"
here="$(cd "$(dirname "$0")" && pwd)"
[ -n "${PUSH_TOKEN:-}" ] || { echo "PUSH_TOKEN is not set" >&2; exit 2; }

# gh_api METHOD URL [BODY_FILE]: prints the body, then the HTTP code on
# the last line.
gh_api() {
  local method="$1" url="$2" data="${3:-}"
  {
    printf 'header = "Authorization: Bearer %s"\n' "$PUSH_TOKEN"
    printf 'header = "Accept: application/vnd.github+json"\n'
    printf 'header = "X-GitHub-Api-Version: 2022-11-28"\n'
    printf 'header = "Content-Type: application/json"\n'
  } | curl -sS --retry 3 --config - -X "$method" -w '\n%{http_code}' \
      ${data:+--data-binary "@$data"} "$url"
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

out=$(gh_api GET "$api/tags?per_page=100")
code="${out##*$'\n'}"
[ "$code" = 200 ] || { echo "cannot list the tags of $repo (HTTP $code)" >&2; exit 1; }
printf '%s' "${out%$'\n'*}" > "$tmp/tags.json"

# Stable versions only, lowest first.
mapfile -t versions < <(python3 -I -c '
import json, re, sys
tags = json.load(open(sys.argv[1]))
vs = [t["name"][1:] for t in tags if re.fullmatch(r"v\d+\.\d+\.\d+", t["name"])]
for v in sorted(vs, key=lambda v: tuple(int(x) for x in v.split("."))):
    print(v)
' "$tmp/tags.json")
[ "${#versions[@]}" -gt 0 ] || { echo "no version tag in $repo"; exit 0; }
latest="${versions[-1]}"

created=0
for v in "${versions[@]}"; do
  out=$(gh_api GET "$api/releases/tags/v$v")
  code="${out##*$'\n'}"
  if [ "$code" = 200 ]; then echo "v$v: release exists"; continue; fi
  [ "$code" = 404 ] || { echo "v$v: cannot read the release (HTTP $code)" >&2; exit 1; }
  if ! notes=$("$here/release-check.sh" --notes "$v" 2>/dev/null); then
    echo "v$v: no CHANGELOG section, skipped"; continue
  fi
  NOTES="$notes" VERSION="$v" REPO="$repo" LATEST="$([ "$v" = "$latest" ] && echo true || echo false)" \
    python3 -I -c '
import json, os, re
v, repo = os.environ["VERSION"], os.environ["REPO"]
blob = f"https://github.com/{repo}/blob/v{v}/"
# Relative links of the CHANGELOG point into the tree of the tag.
notes = re.sub(r"\]\((?![a-z]+:|#)([^)]+)\)", lambda m: "](" + blob + m.group(1) + ")", os.environ["NOTES"])
body = notes.rstrip() + f"""

### Install or upgrade

```sh
# new installation, on a Linux host with Docker and Compose v2
curl -fsSL https://raw.githubusercontent.com/su2626/bastionos-install/main/install.sh | sudo bash

# existing installation
sudo bastionos upgrade {v}
```

Full history: [CHANGELOG.md]({blob}CHANGELOG.md)
"""
print(json.dumps({"tag_name": "v" + v, "name": "BastionOS Community " + v, "body": body,
                  "make_latest": os.environ["LATEST"]}))
' > "$tmp/body.json"
  out=$(gh_api POST "$api/releases" "$tmp/body.json")
  code="${out##*$'\n'}"
  [ "$code" = 201 ] || { echo "v$v: release not created (HTTP $code)" >&2; exit 1; }
  echo "v$v: release created"
  created=$((created + 1))
done
echo "$created release(s) created in $repo"
