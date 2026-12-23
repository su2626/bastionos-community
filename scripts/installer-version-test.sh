#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Versionless upgrades (deploy/install): `newer`, the latest version read
# from the public installer, and the decisions of `bastionos upgrade` and
# install.sh on an installed host with no version. No Docker needed.
set -euo pipefail
cd "$(dirname "$0")/.."
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# newer, the same in both scripts.
for f in deploy/install/bastionos deploy/install/install.sh; do
  sed -n '/^newer() {/,/^}/p' "$f" >"$t/newer.sh"
  # shellcheck disable=SC1091
  . "$t/newer.sh"
  while read -r a b want; do
    if newer "$a" "$b"; then got=yes; else got=no; fi
    [ "$got" = "$want" ] || fail "$f: newer $a $b = $got, want $want"
  done <<'PAIRS'
1.1.0 1.0.0 yes
1.0.0 1.1.0 no
1.1.0 1.1.0 no
1.10.0 1.9.2 yes
1.1.0 1.1.0-rc.1 yes
1.1.0-rc.1 1.1.0 no
1.2.0-rc.1 1.1.0 yes
1.1.0 1.2.0-rc.1 no
1.1.0 1.0 yes
PAIRS
done

# latest_version reads BASTION_LATEST of the installer, and fails on a page
# without one or an address that does not answer.
sed -n '/^LATEST_URL=/,/^}/p' deploy/install/bastionos >"$t/latest.sh"
printf '#!/bin/sh\nBASTION_LATEST=4.5.6\n' >"$t/ok.sh"
printf '<html>not found</html>\n' >"$t/bad.sh"
for case in "file://$t/ok.sh 4.5.6" "file://$t/bad.sh -" "file://$t/missing.sh -"; do
  set -- $case
  got=$(BASTION_LATEST_URL=$1 bash -c ". '$t/latest.sh'; latest_version" 2>/dev/null) || got=-
  [ "$got" = "$2" ] || fail "latest_version from $1 = $got, want $2"
done

# bastionos upgrade with no version, on a fake installation whose Docker
# steps are stubs: up to date, lookup failure, air-gapped, main.
h="$t/home"; mkdir -p "$h/deploy/compose" "$t/bin"
cp deploy/install/bastionos "$h/bastionos"
printf '#!/bin/sh\nexit 0\n' >"$t/bin/docker"; chmod +x "$t/bin/docker"
run_upgrade() {  # VERSION LATEST_URL [env...] -> output; status in $rc
  local v=$1 url=$2; shift 2
  printf 'BASTION_VERSION=%s\nBASTION_REGISTRY=r\n' "$v" >"$h/deploy/compose/.env"
  rc=0
  out=$(env "$@" PATH="$t/bin:$PATH" HOME="$t" LANG=C BASTION_LATEST_URL="$url" \
    BASTION_HOME="$h" bash -c '
      src=$(sed "s/^main \"\$@\"; exit \$?$//" "$BASTION_HOME/bastionos")
      eval "$src"
      check_prerequisites() { :; }
      link_command() { :; }
      ntp_units() { :; }
      upgrade_backup() { echo "WOULD-UPGRADE"; exit 0; }
      enterprise_fetch() { :; }
      cmd_upgrade --no-backup' 2>&1) || rc=$?
}
run_upgrade 4.5.6 "file://$t/ok.sh"
[ $rc = 0 ] && grep -q 'already up to date: 4.5.6' <<<"$out" || fail "same version: $rc $out"
run_upgrade 5.0.0 "file://$t/ok.sh"
[ $rc = 0 ] && grep -q 'already up to date: 5.0.0' <<<"$out" || fail "newer installed: $rc $out"
run_upgrade 4.0.0 "file://$t/ok.sh"
[ $rc = 0 ] && grep -q '4.0.0 → 4.5.6' <<<"$out" && grep -q WOULD-UPGRADE <<<"$out" || fail "older installed: $rc $out"
run_upgrade 4.0.0 "file://$t/missing.sh"
[ $rc != 0 ] && grep -q 'cannot read the latest version' <<<"$out" || fail "lookup failure: $rc $out"
run_upgrade 4.0.0 "file://$t/ok.sh" BASTION_INSTALL_SOURCE=airgap
[ $rc != 0 ] && grep -q 'air-gapped installation' <<<"$out" || fail "air-gapped: $rc $out"
run_upgrade main "file://$t/missing.sh"
[ $rc = 0 ] && grep -q 'main → main' <<<"$out" || fail "main: $rc $out"

# install.sh on an installed host with no version: up to date exits before
# any pull; an older one goes on to BASTION_LATEST (stopped at the pull).
latest=$(sed -n 's/^BASTION_LATEST=//p' deploy/install/install.sh)
d="$t/inst"; mkdir -p "$d/deploy/compose"
# login reads the token on stdin: a fake that exits without reading it
# can break the pipe of install.sh (printf | docker login) and fail it.
printf '#!/bin/sh\ncase "$1" in pull) exit 1;; login) cat >/dev/null;; esac\nexit 0\n' >"$t/bin/docker"
command -v openssl >/dev/null || printf '#!/bin/sh\n' >"$t/bin/openssl"
chmod +x "$t/bin/"*
for case in "$latest up" "99.0.0 up" "0.0.1 pull"; do
  set -- $case
  printf 'BASTION_VERSION=%s\n' "$1" >"$d/deploy/compose/.env"
  rc=0
  out=$(PATH="$t/bin:$PATH" HOME="$t" LANG=C BASTION_REGISTRY_USER=u BASTION_REGISTRY_TOKEN=x \
    bash deploy/install/install.sh --dir "$d" --yes </dev/null 2>&1) || rc=$?
  case $2 in
    up) [ $rc = 0 ] && grep -q "is up to date (latest: $latest)" <<<"$out" || fail "install.sh $1: $rc $out" ;;
    pull) [ $rc != 0 ] && grep -q "installer:$latest" <<<"$out" || fail "install.sh $1: $rc $out" ;;
  esac
done
# signer_identity, the same in both scripts: the signing run's ref must be
# the tag's (W4-WEBINSTALL-01), so a tag moved to an older signed image or
# a main build is refused.
B=https://github.com/su2626/bastionos/.github/workflows/ci.yml@refs
P=https://github.com/su2626/bastionos-premium/.github/workflows/ci.yml@refs
for f in deploy/install/bastionos deploy/install/install.sh; do
  sed -n '/^signer_identity() {/,/^}/p' "$f" >"$t/signer.sh"
  # shellcheck disable=SC1091
  . "$t/signer.sh"
  while read -r img tag san want; do
    re=$(signer_identity "$img" "$tag")
    if [[ $san =~ $re ]]; then got=yes; else got=no; fi
    [ "$got" = "$want" ] || fail "$f: $img:$tag signed by $san = $got, want $want"
  done <<PAIRS
ghcr.io/su2626/bastionos/installer 1.4.0 $B/tags/v1.4.0 yes
ghcr.io/su2626/bastionos/installer 1.4.0 $B/tags/v1.1.0 no
ghcr.io/su2626/bastionos/installer 1.4.0 $B/heads/main no
ghcr.io/su2626/bastionos/installer 1.4.0 $B/tags/v1.4.0-rc.1 no
ghcr.io/su2626/bastionos/installer 1.4.0 $B/tags/v1x4x0 no
ghcr.io/su2626/bastionos/web 1.4.0-rc.1 $B/tags/v1.4.0-rc.1 yes
ghcr.io/su2626/bastionos/web 1.4.0-rc.1 $B/tags/v1.4.0 no
ghcr.io/su2626/bastionos/web 1.4 $B/tags/v1.4.2 yes
ghcr.io/su2626/bastionos/web 1.4 $B/tags/v1.3.0 no
ghcr.io/su2626/bastionos/web 1.4 $B/tags/v1.4.0-rc.1 no
ghcr.io/su2626/bastionos/web main $B/heads/main yes
ghcr.io/su2626/bastionos/web main $B/tags/v1.4.0 no
ghcr.io/su2626/bastionos/web sha-0123456789ab $B/heads/main yes
ghcr.io/su2626/bastionos-premium/access-workflow 1.2.0 $P/tags/v1.2.0 yes
ghcr.io/su2626/bastionos-premium/access-workflow 1.2.0 $B/tags/v1.2.0 no
ghcr.io/su2626/bastionos-premium/access-workflow 1.2.0 $P/tags/v1.1.0 no
PAIRS
done
# enterprise_fetch then enterprise_load (ADR-0158): Docker's ID of a loaded
# image is accepted when it is the manifest's config digest (classic image
# store) or the ID the control plane read from the checked archive for that
# image (containerd image store); any other is refused, and so is a store
# ID given for another image.
cfg1=sha256:$(printf 1%.0s {1..64}) cfg2=sha256:$(printf 2%.0s {1..64})
idx1=sha256:$(printf a%.0s {1..64}) idx2=sha256:$(printf b%.0s {1..64})
cat >"$t/bin/docker" <<'EOF2'
#!/bin/sh
case "$1" in
  load) exit 0 ;;
  image) [ "$2" = inspect ] || exit 1; eval "printf '%s\n' \"\$ID_$(printf '%s' "$5" | tr -c 'a-z0-9\n' _)\"" ;;
  *) exit 0 ;;
esac
EOF2
chmod +x "$t/bin/docker"
run_load() {  # STORE-LINES ID-CP ID-GW -> status in $rc
  printf 'BASTION_VERSION=1.6.3\n' >"$h/deploy/compose/.env"
  rc=0
  out=$(PATH="$t/bin:$PATH" HOME="$t" LANG=C BASTION_HOME="$h" STORE="$1" \
    ID_bastionos_controlplane_enterprise_1_6_3="$2" ID_bastionos_ssh_gateway_enterprise_1_6_3="$3" \
    CFG1=$cfg1 CFG2=$cfg2 bash -c '
      src=$(sed "s/^main \"\$@\"; exit \$?$//" "$BASTION_HOME/bastionos")
      eval "$src"
      compose() { printf "1.6.3 bastionos-enterprise-1.6.3.tar.gz\nbastionos/controlplane-enterprise:1.6.3 %s\nbastionos/ssh-gateway-enterprise:1.6.3 %s\n%b" "$CFG1" "$CFG2" "$STORE"; }
      d=$(mktemp -d); : >"$d/bastionos-enterprise-1.6.3.tar.gz"
      enterprise_fetch 1.6.3 "$d" && enterprise_load && echo LOADED' 2>&1) || rc=$?
}
st="store bastionos/controlplane-enterprise:1.6.3 $idx1\nstore bastionos/ssh-gateway-enterprise:1.6.3 $idx2\n"
run_load "" "$cfg1" "$cfg2"
[ $rc = 0 ] && grep -q LOADED <<<"$out" || fail "classic store: $rc $out"
run_load "$st" "$cfg1" "$cfg2"
[ $rc = 0 ] && grep -q LOADED <<<"$out" || fail "classic store, store lines: $rc $out"
run_load "$st" "$idx1" "$idx2"
[ $rc = 0 ] && grep -q LOADED <<<"$out" || fail "containerd store: $rc $out"
run_load "" "$idx1" "$idx2"
[ $rc != 0 ] && grep -q "not the manifest's: bastionos/controlplane" <<<"$out" || fail "containerd store, no store lines: $rc $out"
run_load "$st" "$idx1" "$idx1"
[ $rc != 0 ] && grep -q "not the manifest's: bastionos/ssh-gateway" <<<"$out" || fail "another image's store ID: $rc $out"
run_load "$st" "$cfg1" ""
[ $rc != 0 ] && grep -q "not the manifest's: bastionos/ssh-gateway" <<<"$out" || fail "image missing: $rc $out"
echo "installer versions: ok"
