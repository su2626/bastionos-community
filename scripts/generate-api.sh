#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Regenerates code from the OpenAPI contract (ADR-0017, EP-PLAT-03):
#   - Go server interfaces and models for the control plane (oapi-codegen)
#   - TypeScript types for the web UI (openapi-typescript)
#   - the response schemas of the website's demo (web/scripts/demo-schema.mjs)
# Generated files are committed; CI runs this script and fails on any diff.
# Tool versions are pinned here and in web/package.json.
set -eu

OAPI_CODEGEN_VERSION=v2.8.2
# The embedded spec is gzipped, and compress/flate output differs across Go
# releases: always build the generator with the exact toolchain of go.work.
root="$(cd "$(dirname "$0")/.." && pwd)"
GOTOOLCHAIN="go$(sed -n 's/^go //p' "$root/go.work")"
export GOTOOLCHAIN
spec="$root/api/openapi/bastionos.v1.yaml"

mkdir -p "$root/services/controlplane/internal/api/apigen"
# Run from the control-plane module so oapi-codegen sees its go.mod.
(cd "$root/services/controlplane" && \
  go run "github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@$OAPI_CODEGEN_VERSION" \
    -config "$root/api/openapi/oapi-codegen.yaml" "$spec")
(cd "$root/web" && npx --no-install openapi-typescript "$spec" -o src/api-schema.gen.ts >/dev/null)
(cd "$root/web" && node scripts/demo-schema.mjs >/dev/null)
echo "generated: services/controlplane/internal/api/apigen/apigen.gen.go, web/src/api-schema.gen.ts, web/src/demo/schema.gen.json"
