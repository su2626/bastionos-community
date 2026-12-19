#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# runner-hygiene.sh: bounded clean-up of a self-hosted CI runner, run at
# the start of the heavy jobs. Each runner has a Docker daemon and a home
# of its own, which only grow: BuildKit layers, images of earlier
# versions, leftovers of cancelled jobs, Go and npm caches. This removes
# what no later job needs and keeps what saves a download:
#
#   - kept: tagged and digest-pinned images (SQL Server, Oracle, kind,
#     Trivy...), the BuildKit cache up to a bound (least recently used
#     goes first), the Go module cache up to a bound;
#   - removed: dangling images, stopped containers, unused networks and
#     anonymous volumes older than a day, the CI tags and Trivy volumes
#     of other runs, kind clusters left by a cancelled job (older than
#     three hours), and a cache that went past its bound;
#   - only when the images go past CI_IMAGES_MAX_GB: unused images made
#     more than 30 days ago (pulled again, once, when next needed).
#
# Never removes anything in use (a running container, an image a
# container uses, the build cache of a running build) and never fails
# the job. The bounds are environment variables, in GB.
set -uo pipefail

build_cache_gb=${CI_BUILD_CACHE_MAX_GB:-15}
images_gb=${CI_IMAGES_MAX_GB:-40}
gocache_gb=${CI_GOCACHE_MAX_GB:-10}
gomodcache_gb=${CI_GOMODCACHE_MAX_GB:-10}
toolcache_gb=${CI_TOOL_CACHE_MAX_GB:-3}
run=${GITHUB_RUN_ID:-none}

log() { echo "runner hygiene: $*"; }

# Size of a directory in GB (0 when it does not exist).
dir_gb() { [ -d "$1" ] && du -s --block-size=1G "$1" 2>/dev/null | cut -f1 || echo 0; }

# A docker system df size ("12.3GB", "512MB", "0B") in GB, rounded down.
to_gb() {
  awk -v s="$1" 'BEGIN {
    n = s + 0; u = s; sub(/^[0-9.]+/, "", u)
    f["B"] = 1e-9; f["kB"] = 1e-6; f["KB"] = 1e-6; f["MB"] = 1e-3; f["GB"] = 1; f["TB"] = 1e3
    printf "%d", n * (u in f ? f[u] : 0)
  }'
}
df_gb() { to_gb "$(docker system df --format '{{.Type}} {{.Size}}' 2>/dev/null | awk -v t="$1" '$0 ~ "^"t" " {print $NF}')"; }

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  log "before: images $(df_gb Images) GB, build cache $(df_gb 'Build Cache') GB"

  # Leftovers of cancelled jobs.
  docker container prune -f --filter until=24h >/dev/null 2>&1 || true
  docker network prune -f --filter until=24h >/dev/null 2>&1 || true
  docker volume prune -f >/dev/null 2>&1 || true
  # Another runner may share this daemon: a volume or a tag of another
  # run is only removed once it is older than six hours (no job lasts
  # that long), never while its run may still be using it.
  now=$(date +%s)
  older_than_6h() { [ -n "$1" ] && [ $(( now - $(date -d "${1% UTC}" +%s 2>/dev/null || echo "$now") )) -gt 21600 ]; }
  for v in $(docker volume ls -q --filter dangling=true 2>/dev/null | grep '^trivy-db-' | grep -v -- "-$run-"); do
    older_than_6h "$(docker volume inspect -f '{{.CreatedAt}}' "$v" 2>/dev/null)" || continue
    docker volume rm "$v" >/dev/null 2>&1 || true
  done
  for c in $(docker ps -a --filter label=io.x-k8s.kind.cluster --format '{{.Label "io.x-k8s.kind.cluster"}}' 2>/dev/null | sort -u); do
    case "$c" in *"$run"*) continue ;; esac
    created=$(docker ps -a --filter "label=io.x-k8s.kind.cluster=$c" --format '{{.CreatedAt}}' | head -1 | cut -d' ' -f1-3)
    age=$(( now - $(date -d "$created" +%s 2>/dev/null || echo "$now") ))
    [ "$age" -gt 10800 ] || continue
    log "kind cluster $c left by an earlier job: deleted"
    if command -v kind >/dev/null 2>&1; then
      kind delete cluster --name "$c" >/dev/null 2>&1 || true
    else
      docker rm -f $(docker ps -aq --filter "label=io.x-k8s.kind.cluster=$c") >/dev/null 2>&1 || true
    fi
  done

  # Tags that only one run uses (0.0.0-ci, ci-<run>, ci-dev-<run>).
  for img in $(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E ':(0\.0\.0-ci|ci-[0-9]+|ci-dev-[0-9]+)$' | grep -v -- "$run"); do
    older_than_6h "$(docker image inspect -f '{{.Metadata.LastTagTime}}' "$img" 2>/dev/null)" || continue
    docker rmi "$img" >/dev/null 2>&1 || true
  done
  docker image prune -f --filter until=24h >/dev/null 2>&1 || true

  # BuildKit cache: least recently used first, down to the bound.
  # (--max-used-space; an older buildx only has --keep-storage, which
  # newer ones read as a space to keep free of pruning.)
  docker builder prune -f --max-used-space "${build_cache_gb}GB" >/dev/null 2>&1 \
    || docker builder prune -f --keep-storage "${build_cache_gb}GB" >/dev/null 2>&1 || true

  if [ "$(df_gb Images)" -gt "$images_gb" ]; then
    log "images above ${images_gb} GB: unused images made more than 30 days ago are removed"
    docker image prune -a -f --filter until=720h >/dev/null 2>&1 || true
  fi
  log "after: images $(df_gb Images) GB, build cache $(df_gb 'Build Cache') GB"
fi

if command -v go >/dev/null 2>&1; then
  gocache=$(go env GOCACHE 2>/dev/null)
  if [ -n "$gocache" ] && [ "$(dir_gb "$gocache")" -gt "$gocache_gb" ]; then
    log "Go build cache above ${gocache_gb} GB: emptied"
    go clean -cache >/dev/null 2>&1 || true
  fi
  gomodcache=$(go env GOMODCACHE 2>/dev/null)
  if [ -n "$gomodcache" ] && [ "$(dir_gb "$gomodcache")" -gt "$gomodcache_gb" ]; then
    log "Go module cache above ${gomodcache_gb} GB: emptied"
    go clean -modcache >/dev/null 2>&1 || true
  fi
fi
for d in "$HOME/.cache/golangci-lint" "$HOME/.npm/_cacache" "$HOME/.cache/trivy"; do
  if [ "$(dir_gb "$d")" -gt "$toolcache_gb" ]; then
    log "$d above ${toolcache_gb} GB: emptied"
    rm -rf "$d"
  fi
done
exit 0
