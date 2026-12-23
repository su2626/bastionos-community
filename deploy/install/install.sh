#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# BastionOS installer (ADR-0095). Public: it holds no secret and no code of
# BastionOS, only the steps to fetch an installation bundle.
#
#   curl -fsSL https://raw.githubusercontent.com/su2626/bastionos-install/main/install.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/su2626/bastionos-install/main/install.sh | sudo bash -s 1.0.0
#
#   bash install.sh [VERSION (default: the latest version, BASTION_LATEST)] [--dir /var/dck/bastionos (asked if not given)] [--yes] [--no-backup]
#   bash install.sh join https://bastion.example.com [--dir DIR]
#                   (a new host of a highly available installation, ADR-0144:
#                    the command and its token come from the console; the
#                    token is asked for, or read from BASTION_JOIN_TOKEN)
#                   [--registry ghcr.io/su2626/bastionos]
#                   [--bundle bastionos-airgap-1.4.0-linux-amd64.tar
#                    (--pubkey release.pub | --unsigned)]
#
# 1. checks Docker, Compose v2 and openssl;
# 2. signs in to the registry when the images are private (a token that can
#    read the packages, kept in <dir>/.docker for upgrades);
# 3. checks the signature of the installer image of VERSION (cosign, signed
#    by BastionOS's CI without a key) and takes the deployment bundle out of
#    it, by digest:
#    Compose files, OpenBao configuration, operating scripts and the
#    `bastionos` command. No source code is installed;
# 4. runs `bastionos install`, which asks its questions on the terminal,
#    writes the configuration and the secrets, pulls the images, starts the
#    stack and checks its health.
#
# On a host that is already installed, it upgrades to VERSION instead,
# after a backup (--no-backup skips it).
# --bundle installs from an air-gapped bundle (ADR-0066) without Internet.
set -euo pipefail

# The latest version: installed when none is named. Moved at each release
# (docs/deployment/RELEASING.md). "main" installs the latest build of the
# main branch, for tests only.
BASTION_LATEST=1.6.3

main() {
  local version= dir=${BASTION_INSTALL_DIR:-} registry=ghcr.io/su2626/bastionos bundle= pubkey= unsigned= yes= nobackup=
  local join_url= join_token=
  if [ "${1:-}" = join ]; then
    [ $# -ge 2 ] || die "join https://<console-address>"
    join_url=${2%/}
    shift 2
    # The token is asked for (or read from BASTION_JOIN_TOKEN): on the
    # command line, any user of the host would see it in the process list.
    # Still taken there from the consoles of 1.6.0.
    case ${1:-} in bosj_*) join_token=$1; shift ;; esac
  fi
  while [ $# -gt 0 ]; do
    case $1 in
      --dir) dir=$2; shift 2 ;;
      --registry) registry=$2; shift 2 ;;
      --bundle) bundle=$2; shift 2 ;;
      --pubkey) pubkey=$2; shift 2 ;;
      --unsigned) unsigned=1; shift ;;
      --yes|-y) yes=1; shift ;;
      --no-backup) nobackup=1; shift ;;
      -h|--help) sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]:-$0}" 2>/dev/null | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
      -*) die "unknown option $1" ;;
      *) [ -z "$version" ] || die "one version only"; version=$1; shift ;;
    esac
  done

  case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in fr*) FR=1 ;; *) FR= ;; esac
  command -v docker >/dev/null || die "$(t "Docker is required: https://docs.docker.com/engine/install/" "Docker est nécessaire : https://docs.docker.com/engine/install/")"
  docker info >/dev/null 2>&1 || die "$(t "cannot talk to Docker (run as root, or as a member of the docker group)" "impossible de joindre Docker (lancez en root, ou membre du groupe docker)")"
  docker compose version >/dev/null 2>&1 || die "$(t "Docker Compose v2 is required" "Docker Compose v2 est nécessaire")"
  command -v openssl >/dev/null || die "$(t "openssl is required" "openssl est nécessaire")"

  # The installation directory: --dir, BASTION_INSTALL_DIR, or asked on the
  # terminal (the default kept under --yes or without a terminal).
  if [ -z "$dir" ]; then
    dir=/var/dck/bastionos
    if [ -z "$yes" ] && [ ! -s "$dir/deploy/compose/.env" ] && (: </dev/tty) 2>/dev/null; then
      local answer=
      printf '%s [%s]: ' "$(t "Installation directory" "Dossier d'installation")" "$dir" >&2
      IFS= read -r answer </dev/tty || true
      [ -z "$answer" ] || dir=$answer
    fi
  fi
  case $dir in /*) ;; *) die "$(t "the installation directory must be an absolute path: $dir" "le dossier d'installation doit être un chemin absolu : $dir")" ;; esac
  dir=${dir%/}

  # A new host of a highly available installation (ADR-0144): paired with
  # the console first, it then installs the version the installation runs,
  # with its shared files.
  if [ -n "$join_url" ]; then
    [ -z "$bundle" ] && [ -z "$version" ] || die "$(t "join takes no version and no --bundle" "join ne prend ni version ni --bundle")"
    [ ! -s "$dir/deploy/compose/.env" ] || die "$(t "BastionOS is already installed in $dir: a joining host starts empty" "BastionOS est déjà installé dans $dir : une machine qui rejoint part de zéro")"
    umask 077
    mkdir -p "$dir"
    [ -n "$join_token" ] || join_token=${BASTION_JOIN_TOKEN:-}
    if [ -z "$join_token" ]; then
      { : </dev/tty; } 2>/dev/null || die "$(t "join: no terminal to ask for the token: set BASTION_JOIN_TOKEN" "join : pas de terminal pour demander le jeton : définissez BASTION_JOIN_TOKEN")"
      printf '%s' "$(t "Join token from the console (bosj_..., not shown): " "Jeton d'appairage de la console (bosj_..., masqué) : ")" >/dev/tty
      IFS= read -rs join_token </dev/tty || true
      printf '\n' >/dev/tty
    fi
    JOIN_DIR=$(mktemp -d "$dir/.join.XXXXXX")
    ha_join "$join_url" "$join_token" "$JOIN_DIR"
    version=$JOIN_VERSION
    yes=1
  fi

  if [ -n "$bundle" ]; then
    offline "$bundle"
    registry=bastionos
    export BASTION_INSTALL_SOURCE=airgap
  fi
  if [ -z "$version" ]; then
    local current=
    [ ! -f "$dir/deploy/compose/.env" ] || current=$(sed -n 's/^BASTION_VERSION=//p' "$dir/deploy/compose/.env" | tail -1)
    if [ -n "$current" ]; then
      # An installed host: the latest version, unless it follows main or a
      # build, or is already there.
      case $current in
        [0-9]*)
          if ! newer "$BASTION_LATEST" "$current"; then
            say "$(t "BastionOS $current in $dir is up to date (latest: $BASTION_LATEST)." "BastionOS $current dans $dir est à jour (dernière version : $BASTION_LATEST).")"
            [ ! -x "$dir/bastionos" ] || link_command "$dir"
            exit 0
          fi
          version=$BASTION_LATEST ;;
        *) version=$current ;;
      esac
    else
      version=$BASTION_LATEST
      say "$(t "no version given: installing the latest version, $version" "aucune version donnée : installation de la dernière version, $version")"
    fi
  fi
  printf '%s\n' "$version" | grep -Eq '^(main|sha-[0-9a-f]{12}|[0-9]+\.[0-9]+(\.[0-9]+(-[0-9A-Za-z.-]+)?)?)$' ||
    die "$(t "not a version: $version (1.0.0, 1.0, main or sha-<12 hex>)" "version invalide : $version (1.0.0, 1.0, main ou sha-<12 hex>)")"

  umask 022
  mkdir -p "$dir"
  chmod 750 "$dir"
  export DOCKER_CONFIG="$dir/.docker"
  mkdir -p "$DOCKER_CONFIG"
  chmod 700 "$DOCKER_CONFIG"

  local img="$registry/installer:$version"
  if [ -z "$bundle" ]; then
    login "$img"
    docker pull -q "$img" >/dev/null || die "$(t "cannot pull $img: does version $version exist, and may this token read it?" "impossible de tirer $img : la version $version existe-t-elle, et ce jeton peut-il la lire ?")"
    # The image signed by BastionOS's CI, by digest from here on.
    img=$(verify_image "$img" "$version") || exit 1
  fi

  # An installed host is upgraded: its own command knows how.
  if [ -s "$dir/deploy/compose/.env" ] && [ -x "$dir/bastionos" ]; then
    say "$(t "BastionOS is installed in $dir: upgrading to $version." "BastionOS est installé dans $dir : mise à jour vers $version.")"
    link_command "$dir"
    exec "$dir/bastionos" upgrade "$version" ${yes:+--yes} ${nobackup:+--no-backup}
  fi

  say "$(t "Fetching the bundle $version..." "Récupération du bundle $version...")"
  local tmp cid
  tmp=$(mktemp -d "$dir/.bundle.XXXXXX")
  cid=$(docker create "$img" bundle) || die "$(t "image $img not found" "image $img introuvable")"
  docker cp "$cid:/bundle/." "$tmp" >/dev/null
  docker rm -f "$cid" >/dev/null
  [ -f "$tmp/bastionos" ] || die "$(t "$img holds no bundle" "$img ne contient pas de bundle")"
  # The bundle's own command places it (it keeps nothing of a former one).
  BASTION_HOME="$dir" bash "$tmp/bastionos" place-bundle "$tmp"
  rm -rf "$tmp"
  printf '%s\n' "$version" >"$dir/VERSION"
  link_command "$dir"

  if [ -n "$join_url" ]; then
    # The shared files of the installation, this host's name, then the
    # bundle's command finishes (Enterprise archive, start on standby).
    mkdir -p "$dir/deploy/compose"
    tar -C "$dir/deploy/compose" --no-same-owner -xf "$JOIN_DIR/shared.tar"
    rm -rf "$JOIN_DIR"
    chmod 600 "$dir/deploy/compose/.env"
    sed -i '/^BASTION_NODE=/d' "$dir/deploy/compose/.env"
    printf 'BASTION_NODE=%s\n' "$JOIN_NODE" >>"$dir/deploy/compose/.env"
    exec "$dir/bastionos" join-finish
  fi

  local args=(install --version "$version" --registry "$registry")
  [ -z "$bundle" ] || args+=(--premium-registry bastionos)
  [ -z "$yes" ] || args+=(--yes)
  exec "$dir/bastionos" "${args[@]}"
}

# ha_join URL TOKEN DIR: pairs this host with the console (ADR-0144) and
# leaves the installation's shared files in DIR/shared.tar; sets
# JOIN_NODE and JOIN_VERSION. Only openssl and curl: an X25519 key made
# here, the token spent with it, the six-digit code shown on both sides,
# then, once an administrator accepted, the files encrypted to that key
# (X25519, HKDF-SHA256, AES-256-CBC then HMAC-SHA256).
JOIN_NODE= JOIN_VERSION= JOIN_DIR=
ha_join() {
  local url=$1 token=$2 work=$3 pub code status out i
  printf '%s\n' "$url" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$' ||
    die "$(t "join: the console address is https://name[:port]: $url" "join : l'adresse de la console est https://nom[:port] : $url")"
  printf '%s\n' "$token" | grep -Eq '^bosj_[A-Za-z0-9_-]{43}$' ||
    die "$(t "join: this is not a join token (bosj_...): make one in the console" "join : ce n'est pas un jeton d'appairage (bosj_...) : créez-en un dans la console")"
  command -v curl >/dev/null || die "$(t "curl is required" "curl est nécessaire")"
  openssl genpkey -algorithm X25519 -out "$work/host.pem" 2>/dev/null ||
    die "$(t "openssl 3 is required (X25519)" "openssl 3 est nécessaire (X25519)")"
  openssl pkey -in "$work/host.pem" -pubout -outform DER | tail -c 32 >"$work/host.pub"
  pub=$(b64url <"$work/host.pub")
  code=$(pairing_code "$token" "$pub")
  # The token goes in on stdin (printf is a builtin), never in curl's
  # arguments.
  status=$(printf '{"token":"%s","public_key":"%s"}' "$token" "$pub" |
    curl -sS --proto =https -o "$work/join.json" -w '%{http_code}' -H 'Content-Type: application/json' \
    --data-binary @- "$url/api/v1/ha/join") ||
    die "$(t "join: cannot reach $url" "join : impossible de joindre $url")"
  case $status in
    202) ;;
    401) die "$(t "join: the token is unknown, used or expired: make a new one in the console" "join : jeton inconnu, déjà utilisé ou expiré : créez-en un nouveau dans la console")" ;;
    *) die "$(t "join: $url answered $status" "join : $url a répondu $status")" ;;
  esac
  local id node version server_code
  id=$(json_field id <"$work/join.json")
  node=$(json_field node <"$work/join.json")
  version=$(json_field version <"$work/join.json")
  server_code=$(json_field pairing_code <"$work/join.json")
  printf '%s\n' "$id" | grep -Eq '^[0-9a-f-]{36}$' && printf '%s\n' "$node" | grep -Eq '^[a-z0-9][a-z0-9.-]{0,62}$' &&
    printf '%s\n' "$version" | grep -Eq '^[0-9A-Za-z.+-]{1,64}$' || die "$(t "join: unexpected answer from $url" "join : réponse inattendue de $url")"
  [ "$server_code" = "$code" ] || die "$(t "join: the console computed another pairing code: stop, someone may be in between" "join : la console a calculé un autre code d'appairage : arrêtez, quelqu'un est peut-être entre les deux")"
  say ""
  say "  $(t "Host" "Machine") $node — $(t "pairing code" "code d'appairage") : $code"
  say "  $(t "In the console (Installation > High availability), check that the same code shows, then Accept." "Dans la console (Installation > Haute disponibilité), vérifiez que le même code s'affiche, puis Acceptez.")"
  say ""
  # 15 minutes for the acceptance, a poll every 5 seconds.
  for i in $(seq 180); do
    status=$(printf '{"token":"%s"}' "$token" |
      curl -sS --proto =https -o "$work/bundle.json" -w '%{http_code}' -H 'Content-Type: application/json' \
      --data-binary @- "$url/api/v1/ha/join/$id/bundle") || status=000
    case $status in
      200) break ;;
      202|000|429|5*) sleep 5 ;;
      403) die "$(t "join: an administrator refused this host" "join : un administrateur a refusé cette machine")" ;;
      *) die "$(t "join: the join ended ($status): make a new token in the console" "join : l'appairage a pris fin ($status) : créez un nouveau jeton dans la console")" ;;
    esac
  done
  [ "$status" = 200 ] || die "$(t "join: not accepted within 15 minutes" "join : pas accepté en 15 minutes")"
  open_sealed "$work" "$work/bundle.json" >"$work/shared.tar" ||
    die "$(t "join: the shared files do not open with this host's key" "join : les fichiers partagés ne s'ouvrent pas avec la clé de cette machine")"
  rm -f "$work/host.pem" "$work/bundle.json"
  say "$(t "accepted: installing BastionOS $version as host $node" "acceptée : installation de BastionOS $version comme machine $node")"
  JOIN_NODE=$node JOIN_VERSION=$version
}

# open_sealed WORK FILE: the plaintext of the sealed bundle in FILE, for the
# key WORK/host.pem.
open_sealed() {
  local w=$1 f=$2 shared k mac
  json_field ephemeral_key <"$f" | b64url_decode >"$w/eph.raw"
  json_field iv <"$f" | b64url_decode >"$w/iv.raw"
  json_field ciphertext <"$f" | b64url_decode >"$w/ct.raw"
  json_field mac <"$f" | b64url_decode >"$w/mac.raw"
  [ "$(wc -c <"$w/eph.raw")" -eq 32 ] && [ "$(wc -c <"$w/iv.raw")" -eq 16 ] || return 1
  { printf '\060\052\060\005\006\003\053\145\156\003\041\000'; cat "$w/eph.raw"; } |
    openssl pkey -pubin -inform DER -out "$w/eph.pem" 2>/dev/null || return 1
  shared=$(openssl pkeyutl -derive -inkey "$w/host.pem" -peerkey "$w/eph.pem" | hex) || return 1
  k=$(openssl kdf -keylen 64 -kdfopt digest:SHA256 -kdfopt "hexkey:$shared" \
    -kdfopt "hexsalt:$(hex <"$w/eph.raw")$(hex <"$w/host.pub")" -kdfopt info:bastionos-ha-bundle/v1 HKDF | tr -d ':\n' | tr 'A-F' 'a-f') || return 1
  [ ${#k} -eq 128 ] || return 1
  mac=$(cat "$w/iv.raw" "$w/ct.raw" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${k:64:64}" -binary | hex)
  [ "$mac" = "$(hex <"$w/mac.raw")" ] || return 1
  openssl enc -d -aes-256-cbc -K "${k:0:64}" -iv "$(hex <"$w/iv.raw")" -in "$w/ct.raw"
}

# pairing_code TOKEN PUBKEY: the six digits the console shows too.
pairing_code() {
  local h
  h=$(printf 'bastionos-ha-pairing/v1\n%s\n%s' "$1" "$2" | openssl dgst -sha256 -binary | od -An -tx1 -N4 | tr -d ' \n')
  printf '%06d' $((16#$h % 1000000))
}

hex() { od -An -v -tx1 | tr -d ' \n'; }
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
b64url_decode() {
  local s
  s=$(tr -d '\n' | tr -- '-_' '+/')
  case $(( ${#s} % 4 )) in 2) s="$s==" ;; 3) s="$s=" ;; esac
  printf '%s' "$s" | openssl base64 -d -A
}
# json_field NAME: a string field of the API's one-line JSON on stdin.
json_field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" | head -1; }

# newer A B: A is a later version than B (1.10.0 > 1.9.2, 1.1.0 > 1.1.0-rc.1).
newer() {
  [ "$1" != "$2" ] || return 1
  local a=${1%%-*} b=${2%%-*}
  if [ "$a" = "$b" ]; then
    case $1 in *-*) ;; *) return 0 ;; esac
    case $2 in *-*) ;; *) return 1 ;; esac
  fi
  [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ]
}

# link_command DIR: `bastionos` by name, never over a file that is not a
# link; the full path is said when no link is found in PATH.
link_command() {
  local dir=$1 d at=
  # Root: both /usr/local/bin and /usr/bin, so that any root shell finds it
  # (su, sudo -i, SSH: some lack /usr/local/bin). Otherwise ~/.local/bin.
  for d in /usr/local/bin /usr/bin; do
    [ -d "$d" ] && [ -w "$d" ] || continue
    [ ! -e "$d/bastionos" ] || [ -L "$d/bastionos" ] || continue
    ln -sfn "$dir/bastionos" "$d/bastionos" 2>/dev/null || continue
    at=$d
  done
  if [ -z "$at" ] && [ -n "${HOME:-}" ] && mkdir -p "$HOME/.local/bin" 2>/dev/null &&
    { [ ! -e "$HOME/.local/bin/bastionos" ] || [ -L "$HOME/.local/bin/bastionos" ]; } &&
    ln -sfn "$dir/bastionos" "$HOME/.local/bin/bastionos" 2>/dev/null; then
    at=$HOME/.local/bin
  fi
  if [ -z "$at" ]; then
    warn "$(t "the command is $dir/bastionos (no link could be made: sudo ln -s $dir/bastionos /usr/bin/bastionos)" "la commande est $dir/bastionos (aucun lien n'a pu être créé : sudo ln -s $dir/bastionos /usr/bin/bastionos)")"
  else
    case ":$PATH:" in *":$at:"*) say "$(t "command: bastionos (→ $dir/bastionos)" "commande : bastionos (→ $dir/bastionos)")" ;; *) warn "$(t "$at is not in PATH: open a new session, or run $dir/bastionos" "$at n'est pas dans le PATH : ouvrez une nouvelle session, ou lancez $dir/bastionos")" ;; esac
  fi
}

t() { if [ -n "${FR:-}" ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
say() { printf '%s\n' "$*" >&2; }
warn() { printf '%s %s\n' "$(t "warning:" "attention :")" "$*" >&2; }
die() { printf '%s %s\n' "$(t "error:" "erreur :")" "$*" >&2; exit 1; }

# login IMAGE: pulls the installer image, signing in to its registry first
# when it cannot be read anonymously. The token is read on the terminal (or from
# BASTION_REGISTRY_USER / BASTION_REGISTRY_TOKEN) and passed on stdin.
login() {
  local img=$1 host=${1%%/*} user=${BASTION_REGISTRY_USER:-} token=${BASTION_REGISTRY_TOKEN:-}
  # Pulled already (public images, or a login kept from a former run).
  if docker pull -q "$img" >/dev/null 2>&1; then return 0; fi
  if [ -z "$token" ]; then
    (: </dev/tty) 2>/dev/null || die "$(t "$host needs a login: set BASTION_REGISTRY_USER and BASTION_REGISTRY_TOKEN" "$host demande une connexion : définissez BASTION_REGISTRY_USER et BASTION_REGISTRY_TOKEN")"
    say "$(t "The images on $host are private: sign in with the account and the token (read:packages) you were given." "Les images sur $host sont privées : connectez-vous avec le compte et le jeton (read:packages) qui vous ont été remis.")"
    printf '%s: ' "$(t "Account" "Compte")" >&2
    [ -n "$user" ] || IFS= read -r user </dev/tty
    printf '%s: ' "$(t "Token (hidden)" "Jeton (masqué)")" >&2
    stty -echo </dev/tty 2>/dev/null || true
    IFS= read -r token </dev/tty || true
    stty echo </dev/tty 2>/dev/null || true
    printf '\n' >&2
  fi
  [ -n "$user" ] && [ -n "$token" ] || die "$(t "account and token are required" "le compte et le jeton sont nécessaires")"
  printf '%s' "$token" | docker login "$host" -u "$user" --password-stdin >/dev/null ||
    die "$(t "sign-in to $host refused" "connexion à $host refusée")"
  chmod 600 "$DOCKER_CONFIG/config.json" 2>/dev/null || true
  say "$(t "Signed in to $host (kept in $DOCKER_CONFIG for upgrades)." "Connecté à $host (gardé dans $DOCKER_CONFIG pour les mises à jour).")"
}

# BastionOS's images are signed in CI with cosign, without a key: the
# signature carries a certificate that names the workflow of the repository
# that built the image (GitHub Actions OIDC), and it is written to the
# public Sigstore logs. verify_image IMAGE checks it and prints the image's
# digest reference, which is what is run next: a tag moved after the check
# runs nothing. Every version is checked: no published version is exempt.
# BASTION_SKIP_IMAGE_SIGNATURE=1 skips the check (a mirror
# that dropped the signatures): it is said each time.
COSIGN_IMAGE=${BASTION_COSIGN_IMAGE:-ghcr.io/sigstore/cosign/cosign:v2.6.1@sha256:68839b7f13dac5a6744a5d8818e984dd39183374e37855c19e14d623d9bc9037}
SIGNER_ISSUER=https://token.actions.githubusercontent.com
# signer_identity IMAGE TAG: the workflow run that must have signed IMAGE
# pulled as TAG. The certificate names the ref the run built, and it must
# be the ref of that tag (W4-WEBINSTALL-01): 1.4.0 only from the run of
# v1.4.0, 1.4 from a run of a v1.4.x release, main from main. Otherwise a
# tag moved by whoever holds the registry account to an older signed image
# (a version with known flaws) or to a main build would pass. sha-<commit>
# is built by main and release runs alike.
signer_identity() {
  local repo=bastionos ref v
  case $1 in "${DEFAULT_PREMIUM_REGISTRY:-ghcr.io/su2626/bastionos-premium}"/*|*/bastionos-premium/*) repo=bastionos-premium ;; esac
  v=${2//./[.]}
  case ${2:-} in
    main) ref='heads/main' ;;
    [0-9]*.[0-9]*.[0-9]*) ref="tags/v$v" ;;
    [0-9]*.[0-9]*) ref="tags/v$v[.][0-9]+" ;;
    *) ref='(heads/main|tags/v[0-9][0-9.A-Za-z-]*)' ;;
  esac
  printf '^https://github[.]com/su2626/%s/[.]github/workflows/ci[.]yml@refs/%s$' "$repo" "$ref"
}
# cosign_net: how cosign's container reaches the registry and the Sigstore
# services (TUF, Rekor) when this host goes out through an HTTP proxy: the
# proxy of this shell, or else the Docker daemon's (the one that pulled the
# images). On the host's network, so that a proxy on 127.0.0.1 answers, and
# with the host's certificate authorities, so that a proxy that inspects
# TLS is trusted as it is by the host. Sets COSIGN_NET; empty without a
# proxy.
cosign_net() {
  local hs=${HTTPS_PROXY:-${https_proxy:-}} h=${HTTP_PROXY:-${http_proxy:-}} n=${NO_PROXY:-${no_proxy:-}} ca
  COSIGN_NET=()
  if [ -z "$hs$h" ]; then
    hs=$(docker info -f '{{.HTTPSProxy}}' 2>/dev/null) || hs=
    h=$(docker info -f '{{.HTTPProxy}}' 2>/dev/null) || h=
    n=$(docker info -f '{{.NoProxy}}' 2>/dev/null) || n=
    # docker info masks a proxy's credentials: unusable from here.
    case "$hs$h" in *xxxxx*) hs= h= ;; esac
  fi
  [ -n "$hs$h" ] || return 0
  COSIGN_NET=(--network host -e "HTTPS_PROXY=${hs:-$h}" -e "HTTP_PROXY=${h:-$hs}" -e "NO_PROXY=$n")
  for ca in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
    if [ -s "$ca" ]; then COSIGN_NET+=(-v "$ca:/etc/ssl/certs/ca-certificates.crt:ro"); break; fi
  done
}
verify_image() {
  local img=$1 ver=${2:-} name ref out tag=
  name=${img%@*}
  case ${name##*/} in *:*) tag=${name##*:}; name=${name%:*} ;; esac
  ref=$(docker inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$img" 2>/dev/null | grep -F "$name@sha256:" | head -1) ||
    die "$(t "$img has no registry digest: pull it first" "$img n'a pas d'empreinte de registre : tirez-la d'abord")"
  if [ "${BASTION_SKIP_IMAGE_SIGNATURE:-}" = 1 ]; then
    warn "$(t "signature of $ref not checked (BASTION_SKIP_IMAGE_SIGNATURE)" "signature de $ref non vérifiée (BASTION_SKIP_IMAGE_SIGNATURE)")"
    printf '%s' "$ref"; return 0
  fi
  # cosign's image runs as a non-root user by default, which cannot read
  # the 0600 login: run it as the owner of DOCKER_CONFIG (root inside a
  # rootless daemon, where the host user's files belong to root).
  local as
  as="$(id -u):$(id -g)"
  if docker info -f '{{json .SecurityOptions}}' 2>/dev/null | grep -q rootless; then as=0:0; fi
  cosign_net
  if ! out=$(docker run --rm --user "$as" --tmpfs /tmp -e HOME=/tmp -e DOCKER_CONFIG=/docker -v "$DOCKER_CONFIG:/docker:ro" ${COSIGN_NET[@]+"${COSIGN_NET[@]}"} "$COSIGN_IMAGE" verify \
      --certificate-oidc-issuer "$SIGNER_ISSUER" --certificate-identity-regexp "$(signer_identity "$name" "$tag")" \
      -o text "$ref" 2>&1); then
    say "$out"
    die "$(t "the signature of $ref does not check: do not run this image" "la signature de $ref ne se vérifie pas : n'utilisez pas cette image")"
  fi
  printf '%s' "$ref"
}

# offline BUNDLE.tar: verifies and loads an air-gapped bundle (ADR-0066).
# Nothing from the archive runs: the signature and the checksums are
# checked here, as deploy/airgap/install.sh does, then only the image
# archive is handed to docker load.
offline() {
  local tar=$1 tmp b listed present
  [ -s "$tar" ] || die "$(t "no such file: $tar" "fichier introuvable : $tar")"
  [ -n "$pubkey" ] || [ -n "$unsigned" ] || die "$(t "give the release public key with --pubkey (or --unsigned for a test bundle)" "donnez la clé publique de la version avec --pubkey (ou --unsigned pour un bundle de test)")"
  [ -z "$pubkey" ] || [ -s "$pubkey" ] || die "$(t "no such public key: $pubkey" "clé publique introuvable : $pubkey")"
  command -v sha256sum >/dev/null || die "$(t "sha256sum is required" "sha256sum est nécessaire")"
  tmp=$(mktemp -d)
  # No absolute path nor .. in the archive.
  if tar -tf "$tar" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then rm -rf "$tmp"; die "$(t "unsafe paths in $tar" "chemins dangereux dans $tar")"; fi
  tar -C "$tmp" --no-same-owner -xf "$tar"
  b=$(find "$tmp" -mindepth 1 -maxdepth 1 -type d | head -1)
  [ -n "$b" ] && [ -s "$b/SHA256SUMS" ] && [ -s "$b/images.tar.gz" ] || { rm -rf "$tmp"; die "$(t "not an air-gapped bundle: $tar" "ce n'est pas un bundle hors ligne : $tar")"; }
  if [ -n "$pubkey" ]; then
    [ -s "$b/SHA256SUMS.sig" ] || { rm -rf "$tmp"; die "$(t "this bundle is not signed" "ce bundle n'est pas signé")"; }
    openssl pkeyutl -verify -pubin -inkey "$pubkey" -rawin -in "$b/SHA256SUMS" -sigfile "$b/SHA256SUMS.sig" >/dev/null 2>&1 ||
      { rm -rf "$tmp"; die "$(t "the signature does not match $pubkey: do not install this bundle" "la signature ne correspond pas à $pubkey : n'installez pas ce bundle")"; }
  else
    warn "$(t "signature not checked (--unsigned): the checksums prove nothing about the origin" "signature non vérifiée (--unsigned) : les sommes de contrôle ne prouvent rien de l'origine")"
  fi
  (cd "$b" && sha256sum --quiet -c SHA256SUMS) || { rm -rf "$tmp"; die "$(t "a file of the bundle does not match SHA256SUMS" "un fichier du bundle ne correspond pas à SHA256SUMS")"; }
  listed=$(sed 's/^[0-9a-f]\{64\}  //' "$b/SHA256SUMS" | LC_ALL=C sort)
  present=$(cd "$b" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.sig | sed 's|^\./||' | LC_ALL=C sort)
  [ "$listed" = "$present" ] || { rm -rf "$tmp"; die "$(t "the bundle has files SHA256SUMS does not list" "le bundle contient des fichiers absents de SHA256SUMS")"; }
  say "$(t "Loading the images..." "Chargement des images...")"
  gzip -dc "$b/images.tar.gz" | docker load -q >/dev/null || { rm -rf "$tmp"; die "docker load"; }
  [ -n "$version" ] || version=$(head -1 "$b/VERSION")
  rm -rf "$tmp"
}

main "$@"; exit $?
