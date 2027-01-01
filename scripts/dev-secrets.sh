#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Generates random local secrets for Docker Compose development.
# Files are written to deploy/compose/.secrets/ (git-ignored) and are never
# overwritten if they already exist, except the certificates made here, which
# are renewed before they end.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
dir="$root/deploy/compose/.secrets"
mkdir -p "$dir"
# The files stay readable by the containers' users (see below); the
# directory keeps the other accounts of the host out, as the installer
# already does (PT3-SECRETS-01). Docker reads secret files as root.
chmod 700 "$dir"

for name in postgres_password valkey_password openbao_dev_root_token openbao_join_token openbao_unseal_key s3_access_key s3_secret_key mfa_seed_key discovery_seal_key; do
  file="$dir/$name"
  if [ ! -s "$file" ]; then
    # 32 random bytes, hex encoded (64 characters).
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$file"
    # Compose bind-mounts secret files as-is: containers running as non-root
    # users must be able to read them. The directory itself is git-ignored.
    chmod 644 "$file"
    echo "created $file"
  fi
done

# Certificates made here last ten years, and are made again when less than
# two are left: `bastionos apply` and `bastionos upgrade` run this script.
# The keys next to them never change by themselves, so a shorter life would
# protect nothing, and an installation must not stop on a date.
cert_days=3650
renew_before=$((730 * 86400))
need_openssl() {
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required to create development certificates" >&2; exit 1; }
}
ends_soon() { ! openssl x509 -in "$1" -noout -checkend "$renew_before" >/dev/null 2>&1; }
subject_has() { openssl x509 -in "$1" -noout -subject 2>/dev/null | grep -q "$2"; }
# replace NEW FILE: written in place, never renamed: Compose mounts the file
# itself, and a running container would keep the old one.
replace() { cat "$1" > "$2" && rm -f "$1"; }

# Internal mTLS (EP-PLAT-04): a development CA and one certificate per
# component with its SPIFFE ID. Production uses cert-manager or OpenBao PKI.
tls="$dir/internal-tls"
need_openssl
mkdir -p "$tls"
ca_name="BastionOS development internal CA"
# make_ca OUT: the CA certificate of ca.key. Made again with the same key and
# name, it accepts the certificates signed before, and a host that still has
# the previous one accepts the new ones.
make_ca() {
  openssl req -x509 -key "$tls/ca.key" -days "$cert_days" -sha256 -subj "/CN=$ca_name" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$1" 2>/dev/null
}
if [ ! -s "$tls/ca.pem" ]; then
  (umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tls/ca.key" 2>/dev/null)
  make_ca "$tls/ca.pem"
elif [ -s "$tls/ca.key" ] && ends_soon "$tls/ca.pem" && subject_has "$tls/ca.pem" "$ca_name"; then
  make_ca "$tls/ca.new"
  replace "$tls/ca.new" "$tls/ca.pem"
  echo "renewed $tls/ca.pem"
fi
# A component added later gets its certificate from the same CA. A host that
# joined a high-availability installation holds no CA key (ADR-0150): its
# certificates came made, and are renewed on the first host.
for pair in controlplane:controlplane ssh-gateway:gateway/ssh db-gateway:gateway/db entry:entry \
    access-workflow:module/access-workflow secrets-autopilot:module/secrets-autopilot \
    infrastructure-discovery:module/infrastructure-discovery compliance-center:module/compliance-center \
    operations-ha:module/operations-ha security-intelligence:module/security-intelligence \
    web-browser:web-browser; do
  name="${pair%%:*}"
  id="${pair#*:}"
  done=created
  if [ -s "$tls/$name.pem" ]; then
    done=renewed
    [ -s "$tls/ca.key" ] && ends_soon "$tls/$name.pem" || continue
    # Not one of ours: the operator renews it.
    openssl x509 -in "$tls/$name.pem" -noout -issuer 2>/dev/null | grep -q "$ca_name" || continue
  fi
  [ -s "$tls/ca.key" ] || { echo "$tls/ca.key is missing: delete $tls to make a new development CA" >&2; exit 1; }
  # Renewed with its key: a component that reads the files meanwhile never
  # finds a certificate and a key that do not match.
  [ -s "$tls/$name.key" ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tls/$name.key" 2>/dev/null
  openssl req -new -key "$tls/$name.key" -subj "/CN=$name" -out "$tls/$name.csr" 2>/dev/null
  printf 'subjectAltName=URI:spiffe://bastionos/%s,DNS:%s\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' \
    "$id" "$name" > "$tls/$name.ext"
  openssl x509 -req -in "$tls/$name.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial \
    -days "$cert_days" -extfile "$tls/$name.ext" -out "$tls/$name.new" 2>/dev/null
  replace "$tls/$name.new" "$tls/$name.pem"
  rm -f "$tls/$name.csr" "$tls/$name.ext"
  chmod 644 "$tls/$name.pem" "$tls/$name.key" # readable by the non-root containers (development only, git-ignored)
  echo "$done $tls/$name.pem (development internal certificate, spiffe://bastionos/$id)"
done
chmod 644 "$tls/ca.pem"
[ ! -f "$tls/ca.key" ] || chmod 600 "$tls/ca.key" # never mounted into a container

# self_signed DIR NAME SAN: DIR/cert.pem and DIR/key.pem, made when missing,
# and again with the same key when they end soon and are still ours.
self_signed() {
  if [ -s "$1/cert.pem" ]; then
    [ -s "$tls/ca.key" ] && [ -s "$1/key.pem" ] && ends_soon "$1/cert.pem" && subject_has "$1/cert.pem" "$2" || return 0
  fi
  self_signed_make "$@"
}
self_signed_make() {
  mkdir -p "$1"
  [ -s "$1/key.pem" ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1/key.pem" 2>/dev/null
  openssl req -x509 -key "$1/key.pem" -days "$cert_days" -sha256 -subj "/CN=$2" \
    -addext "subjectAltName=$3" -out "$1/cert.new" 2>/dev/null
  replace "$1/cert.new" "$1/cert.pem"
  chmod 644 "$1/cert.pem" "$1/key.pem" # read by the non-root containers (development only, git-ignored)
  echo "created $1 ($2)"
}

# Certificate of the public name users reach through an access relay
# (ADR-0043), held by the relay entry.
self_signed "$dir/relay-web-tls" "BastionOS access relay (development)" "DNS:localhost,IP:127.0.0.1"

# setting NAME: its value in the environment, else in the .env of Compose.
setting() {
  eval "v=\${$1:-}"
  [ -n "$v" ] || [ ! -f "$root/deploy/compose/.env" ] ||
    v=$(sed -n "s/^$1=//p" "$root/deploy/compose/.env" | tail -1 | tr -d "\"'\r")
  printf '%s' "$v"
}
# The name users give the database gateway, as the console writes it in a
# kubeconfig: BASTION_DB_PUBLIC_HOST, else the host of the console's URL.
public_host() {
  h=$(setting BASTION_DB_PUBLIC_HOST)
  [ -n "$h" ] || h=$(setting BASTION_PUBLIC_URL | sed 's|^[a-z]*://||; s|/.*||; s|\(.*\]\):[0-9]*$|\1|; s|^\([^:]*\):[0-9]*$|\1|')
  h=$(printf '%s' "$h" | tr -d '[]')
  case $h in *[!A-Za-z0-9.:-]*) h= ;; esac
  printf '%s' "$h"
}

# Certificate of the database gateway for database and Kubernetes clients
# (ADR-0032, ADR-0072), for the name they reach it by: kubectl refuses any
# other. Up to 1.6.5 it named localhost only, and the name may change: ours
# is then made again, with the same key and subject, so that the kubeconfigs
# given before still accept it and the hosts of a cluster never disagree.
db_name="BastionOS database gateway (development)"
db_san="DNS:localhost,IP:127.0.0.1,DNS:db-gateway"
db_host=$(public_host)
db_cert="$dir/db-listener-tls/cert.pem"
case $db_host in
  ''|localhost|127.0.0.1) db_check= ;;
  *:*) db_check=-checkip ;;
  *[!0-9.]*) db_check=-checkhost ;;
  *) db_check=-checkip ;;
esac
if [ -n "$db_check" ]; then
  if [ "$db_check" = -checkip ]; then db_san="IP:$db_host,$db_san"; else db_san="DNS:$db_host,$db_san"; fi
  if [ -s "$db_cert" ] && [ -s "$dir/db-listener-tls/key.pem" ] && subject_has "$db_cert" "$db_name" &&
      ! openssl x509 -in "$db_cert" -noout "$db_check" "$db_host" 2>/dev/null | grep -q "does match"; then
    self_signed_make "$dir/db-listener-tls" "$db_name" "$db_san"
  fi
fi
self_signed "$dir/db-listener-tls" "$db_name" "$db_san"

# SSH host key of the gateway (EP-SSH-01): users pin it on first connection,
# so it must survive restarts. Ed25519, PKCS#8 PEM.
key="$dir/ssh_host_ed25519_key"
if [ ! -s "$key" ]; then
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required to create the SSH host key" >&2; exit 1; }
  openssl genpkey -algorithm ed25519 -out "$key" 2>/dev/null
  chmod 644 "$key" # read by the non-root gateway container (development only, git-ignored)
  echo "created $key"
fi
