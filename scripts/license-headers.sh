#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# license-headers.sh [--check]: the SPDX header of the core's source files
# (ADR-0118). Without --check, adds it where it is missing; with --check,
# lists the files without it and fails. Covers Go, TypeScript and
# JavaScript of the console, CSS, and shell scripts tracked by git;
# generated files (*.gen.*, or a "Code generated" line) and test data are
# left out. Third-party code under a vendor/ directory keeps its own
# license: it needs an SPDX line, but never gets this one.
set -euo pipefail
cd "$(dirname "$0")/.."
check=
[ "${1:-}" != --check ] || check=1
spdx="SPDX-License-Identifier: AGPL-3.0-only"
holder="Copyright (c) 2026 Lefeuvre IT Systems"
missing=0
while IFS= read -r f; do
  case $f in
    */testdata/*|*/node_modules/*|web/dist/*|*.gen.*) continue ;;
  esac
  [ -f "$f" ] || continue
  grep -q "Code generated .* DO NOT EDIT" "$f" && continue
  head -n 5 "$f" | grep -qF "$spdx" && continue
  case $f in
    */vendor/*)
      head -n 5 "$f" | grep -q "SPDX-License-Identifier: " && continue
      echo "$f: third-party code without an SPDX line of its own" >&2
      missing=1
      continue ;;
  esac
  if [ -n "$check" ]; then
    echo "$f"
    missing=1
    continue
  fi
  case $f in
    *.go|*.ts|*.tsx|*.js|*.mjs) printf '// %s\n// %s\n\n' "$spdx" "$holder" | cat - "$f" > "$f.tmp" ;;
    *.css) printf '/* %s\n * %s */\n\n' "$spdx" "$holder" | cat - "$f" > "$f.tmp" ;;
    *)
      if head -n 1 "$f" | grep -q '^#!'; then
        { head -n 1 "$f"; printf '# %s\n# %s\n' "$spdx" "$holder"; tail -n +2 "$f"; } > "$f.tmp"
      else
        printf '# %s\n# %s\n' "$spdx" "$holder" | cat - "$f" > "$f.tmp"
      fi ;;
  esac
  chmod --reference="$f" "$f.tmp"
  mv "$f.tmp" "$f"
done < <(git ls-files '*.go' 'web/src/*.ts' 'web/src/*.tsx' 'web/src/*.js' 'web/src/*.css' 'web/*.ts' 'web/*.js' 'web/*.mjs' '*.sh' deploy/install/bastionos)
if [ -n "$check" ] && [ "$missing" = 1 ]; then
  echo "these files have no SPDX header: scripts/license-headers.sh adds it" >&2
  exit 1
fi
