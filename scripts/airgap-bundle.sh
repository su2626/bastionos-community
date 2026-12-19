#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Builds the air-gapped installation bundle of a BastionOS version: every
# image the stack runs (BastionOS's own and the third-party ones Compose
# starts, pinned by digest), the Compose files, the Helm chart, the
# operating scripts, checksums and an optional signature. See
# deploy/airgap/README.md.
#
#   scripts/airgap-bundle.sh 1.4.0 [--platform linux/amd64] [--out dist]
#                            [--no-build] [--sign-key release.key]
#
# --no-build takes the images already tagged bastionos/<service>:<version>.
# --sign-key signs SHA256SUMS with an Ed25519 private key (PEM, OpenSSL 3).
set -eu

usage() { sed -n 2,13p "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -ge 1 ] || usage
version=$1
shift
case $version in
  -*|"") usage ;;
esac
platform=linux/amd64 out=dist build=1 key=
while [ $# -gt 0 ]; do
  case $1 in
    --platform) platform=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --no-build) build=; shift ;;
    --sign-key) key=$2; shift 2 ;;
    *) usage ;;
  esac
done
printf %s "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' || {
  echo "version must be semver, like 1.4.0 or 1.4.0-rc.1" >&2; exit 2; }

root="$(cd "$(dirname "$0")/.." && pwd)"
arch=$(printf %s "$platform" | tr / -)
name="bastionos-airgap-$version-$arch"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
dir="$out/$name"
[ ! -e "$dir" ] && [ ! -e "$dir.tar" ] || { echo "$dir or $dir.tar exists already" >&2; exit 1; }
mkdir -p "$dir"
cleanup() { [ -n "${done:-}" ] || rm -rf "$dir"; }
trap cleanup EXIT

# The Community images. The Enterprise ones (the relay entry, the site
# connector, the access relay, ADR-0111) come in the Enterprise archive.
services="controlplane ssh-gateway db-gateway web web-browser keepalived ha-node installer"

# BastionOS's images.
commit=$(git -C "$root" rev-parse HEAD 2>/dev/null || echo unknown)
for s in $services; do
  ref="bastionos/$s:$version"
  if [ -n "$build" ]; then
    if [ "$s" = web ]; then
      docker buildx build --platform "$platform" --load -f "$root/build/docker/web.Dockerfile" \
        --build-arg VERSION="$version" -t "$ref" "$root"
    elif [ "$s" = web-browser ]; then
      # The isolated browsers of web sessions (ADR-0125).
      docker buildx build --platform "$platform" --load -f "$root/build/docker/web-browser.Dockerfile" \
        --build-arg VERSION="$version" --build-arg COMMIT="$commit" -t "$ref" "$root"
    elif [ "$s" = keepalived ]; then
      # Keepalived for the virtual IP of two hosts (ADR-0145).
      docker buildx build --platform "$platform" --load -f "$root/build/docker/keepalived.Dockerfile" \
        --build-arg VERSION="$version" -t "$ref" "$root"
    elif [ "$s" = ha-node ]; then
      # PostgreSQL under Patroni and etcd, everything included (ADR-0146).
      docker buildx build --platform "$platform" --load -f "$root/build/docker/ha-node.Dockerfile" \
        --build-arg VERSION="$version" -t "$ref" "$root"
    elif [ "$s" = installer ]; then
      # The deployment bundle the bastionos command installs (ADR-0095).
      docker buildx build --platform "$platform" --load -f "$root/build/docker/installer.Dockerfile" \
        --build-arg VERSION="$version" -t "$ref" "$root"
    else
      docker buildx build --platform "$platform" --load -f "$root/build/docker/go-service.Dockerfile" \
        --build-arg SERVICE="$s" --build-arg VERSION="$version" --build-arg COMMIT="$commit" --build-arg GO_TAGS= \
        -t "$ref" "$root"
    fi
  fi
  docker image inspect "$ref" >/dev/null 2>&1 || { echo "missing image $ref (build it, or drop --no-build)" >&2; exit 1; }
  # A development image trusts the publicly known license root (ADR-0081):
  # it never goes into a bundle.
  if [ "$s" != web ] && [ "$s" != installer ] && [ "$s" != keepalived ] && [ "$s" != ha-node ]; then
    tags=$(docker image inspect -f '{{index .Config.Labels "com.bastion-os.go-tags"}}' "$ref")
    [ -z "$tags" ] || { echo "$ref is a development image (Go tags: $tags); rebuild it without BASTION_GO_TAGS" >&2; exit 1; }
  fi
  printf '%s\n' "$ref" >> "$dir/images.txt"
done

# Third-party images of the stack, pinned by digest in the Compose files.
# Demonstration and test files (demo-*, ssh-e2e, relay-local) are not
# part of an installation.
compose_files="deploy/compose/compose.yaml deploy/compose/compose.ha.yaml deploy/compose/compose.external-openbao.yaml
  deploy/compose/compose.relay.yaml deploy/compose/compose.tls.yaml deploy/connector/compose.yaml deploy/relay/compose.yaml"
for f in $compose_files; do
  sed -n 's/^[[:space:]]*image:[[:space:]]*\([^$[:space:]][^[:space:]]*@sha256:[0-9a-f]\{64\}\)[[:space:]]*$/\1/p' "$root/$f"
done | sort -u > "$dir/third-party.txt"
while read -r pinned; do
  docker pull --quiet --platform "$platform" "$pinned" >/dev/null
  tag=${pinned%@*}
  docker tag "$pinned" "$tag"
  printf '%s %s\n' "$tag" "${pinned#*@}" >> "$dir/images.txt"
done < "$dir/third-party.txt"
rm "$dir/third-party.txt"

# One archive for every image. --platform keeps a multi-platform index to
# the bundle's platform where the daemon supports it.
set -- $(cut -d' ' -f1 "$dir/images.txt")
# Saved to a file first: in a pipe, a failed docker save would go unseen and
# an empty archive would be signed.
if docker save --help 2>/dev/null | grep -q -- '--platform'; then
  docker save --platform "$platform" -o "$dir/images.tar" "$@"
else
  docker save -o "$dir/images.tar" "$@"
fi
[ -s "$dir/images.tar" ] || { echo "docker save wrote nothing" >&2; exit 1; }
gzip -6 "$dir/images.tar"

# Deployment files. The bundle's Compose files name third-party images by
# tag: an image loaded from an archive has no registry digest on every
# Docker image store, and the archive is covered by SHA256SUMS instead.
mkdir -p "$dir/deploy" "$dir/scripts"
for d in compose connector relay openbao helm observability; do
  cp -R "$root/deploy/$d" "$dir/deploy/"
done
rm -rf "$dir/deploy/compose/.secrets" "$dir/deploy/compose/e2e" "$dir/deploy/compose/compose.demo-"*.yaml \
  "$dir/deploy/compose/compose.ssh-e2e.yaml" "$dir/deploy/compose/compose.e2e-devlicense.yaml" "$dir/deploy/compose/compose.relay-local.yaml"
# The chart's default image tag is its appVersion: make it the bundle's.
sed 's/^appVersion:.*/appVersion: "'"$version"'"/' "$dir/deploy/helm/bastionos/Chart.yaml" > "$dir/chart.tmp"
mv "$dir/chart.tmp" "$dir/deploy/helm/bastionos/Chart.yaml"
grep -q "^appVersion: \"$version\"\$" "$dir/deploy/helm/bastionos/Chart.yaml" || { echo "could not set the chart's appVersion" >&2; exit 1; }
for f in $(find "$dir/deploy" -name 'compose*.yaml'); do
  sed 's/^\([[:space:]]*image:[[:space:]]*[^$[:space:]][^[:space:]@]*\)@sha256:[0-9a-f]\{64\}[[:space:]]*$/\1/' "$f" > "$f.tmp"
  mv "$f.tmp" "$f"
done
for s in dev-secrets.sh compose-backup.sh compose-restore.sh backup-passphrase.sh; do
  cp "$root/scripts/$s" "$dir/scripts/"
done
cp "$root/deploy/airgap/install.sh" "$root/deploy/airgap/README.md" "$dir/"
cp -R "$root/docs/deployment" "$dir/docs"
printf '%s\n' "$version" > "$dir/VERSION"
printf '%s\n' "$platform" > "$dir/PLATFORM"

# Checksums of every file, then the signature of the checksums.
(cd "$dir" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig | sed 's|^\./||' | LC_ALL=C sort |
  while read -r f; do sha256sum "$f"; done > SHA256SUMS)
if [ -n "$key" ]; then
  openssl pkeyutl -sign -rawin -inkey "$key" -in "$dir/SHA256SUMS" -out "$dir/SHA256SUMS.sig"
fi

tar -C "$out" -cf "$dir.tar" "$name"
(cd "$out" && sha256sum "$name.tar" > "$name.tar.sha256")
done=1
rm -rf "$dir"
echo "$dir.tar"
[ -n "$key" ] || echo "warning: the bundle is not signed (no --sign-key)" >&2
