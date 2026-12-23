#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Builds the browser-only demo of the console for the website (src/demo):
# the real console, its control plane and gateways simulated in the page,
# fictitious data, no network request. Output: dist-demo/, served under
# /demo/. With a directory argument (the website's demo/ folder), replaces
# its content with the build.
#   scripts/build-demo.sh ../../bastionos-web/demo
set -eu
here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"
node scripts/demo-schema.mjs >/dev/null
# The version the demo shows is the one of the sources it is built from.
VITE_DEMO_VERSION="$(sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' ../deploy/helm/bastionos/Chart.yaml)"
export VITE_DEMO_VERSION
npx --no-install vite build --mode demo --emptyOutDir >/dev/null
mv dist-demo/demo.html dist-demo/index.html
# Cloudflare Pages serves the nearest 404.html for an address that is not a
# file: a deep link such as /demo/terminal (opened in a new tab) then boots
# the demo instead of the site's 404 page. A rewrite rule in _redirects would
# also catch the scripts, since Pages applies it before the files.
cp dist-demo/index.html dist-demo/404.html
# The console's install icons are not part of the demo.
rm -f dist-demo/site.webmanifest dist-demo/icon-*.png dist-demo/apple-touch-icon.png dist-demo/favicon.ico
if [ "$#" -ge 1 ]; then
  dest="$1"
  case "$dest" in
    */demo|*/demo/) ;;
    *) echo "the destination must be the website's demo/ folder" >&2; exit 1 ;;
  esac
  mkdir -p "$dest"
  find "$dest" -mindepth 1 -delete
  cp -R dist-demo/. "$dest/"
fi
du -sh dist-demo | awk '{print "demo built: " $1}'
