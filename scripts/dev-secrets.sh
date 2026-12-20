#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Generates random local secrets for Docker Compose development.
# Files are written to deploy/compose/.secrets/ (git-ignored) and are never
# overwritten if they already exist.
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

# Internal mTLS (EP-PLAT-04): a development CA and one certificate per
# component with its SPIFFE ID. Production uses cert-manager or OpenBao PKI.
tls="$dir/internal-tls"
if [ ! -s "$tls/ca.pem" ] || [ ! -s "$tls/ca.key" ] || [ ! -s "$tls/entry.pem" ] || [ ! -s "$tls/access-workflow.pem" ] || [ ! -s "$tls/operations-ha.pem" ] || [ ! -s "$tls/security-intelligence.pem" ] || [ ! -s "$tls/web-browser.pem" ]; then
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required to create development certificates" >&2; exit 1; }
  mkdir -p "$tls"
  if [ ! -s "$tls/ca.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
      -subj "/CN=BastionOS development internal CA" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -keyout "$tls/ca.key" -out "$tls/ca.pem" 2>/dev/null
  fi
  # A component added later gets its certificate from the same CA.
  for pair in controlplane:controlplane ssh-gateway:gateway/ssh db-gateway:gateway/db entry:entry \
      access-workflow:module/access-workflow secrets-autopilot:module/secrets-autopilot \
      infrastructure-discovery:module/infrastructure-discovery compliance-center:module/compliance-center \
      operations-ha:module/operations-ha security-intelligence:module/security-intelligence \
      web-browser:web-browser; do
    name="${pair%%:*}"
    id="${pair#*:}"
    [ -s "$tls/$name.pem" ] && continue
    [ -s "$tls/ca.key" ] || { echo "$tls/ca.key is missing: delete $tls to make a new development CA" >&2; exit 1; }
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" \
      -keyout "$tls/$name.key" -out "$tls/$name.csr" 2>/dev/null
    printf 'subjectAltName=URI:spiffe://bastionos/%s,DNS:%s\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' \
      "$id" "$name" > "$tls/$name.ext"
    openssl x509 -req -in "$tls/$name.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial \
      -days 365 -extfile "$tls/$name.ext" -out "$tls/$name.pem" 2>/dev/null
    rm -f "$tls/$name.csr" "$tls/$name.ext"
    chmod 644 "$tls/$name.pem" "$tls/$name.key" # readable by the non-root containers (development only, git-ignored)
    echo "created $tls/$name.pem (development internal certificate, spiffe://bastionos/$id)"
  done
  chmod 644 "$tls/ca.pem"
  # A host that joined a high-availability installation holds no CA key
  # (ADR-0150): its certificates came made.
  [ ! -f "$tls/ca.key" ] || chmod 600 "$tls/ca.key" # never mounted into a container
fi

# Development certificate of the public name users reach through an
# access relay (ADR-0043), held by the relay entry: self-signed.
rtls="$dir/relay-web-tls"
if [ ! -s "$rtls/cert.pem" ]; then
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required to create development certificates" >&2; exit 1; }
  mkdir -p "$rtls"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -subj "/CN=BastionOS access relay (development)" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout "$rtls/key.pem" -out "$rtls/cert.pem" 2>/dev/null
  chmod 644 "$rtls"/*.pem
  echo "created $rtls (development certificate of the relay's public name)"
fi

# Certificate of the database gateway for PostgreSQL clients (ADR-0032),
# self-signed: clients use sslmode=require, or verify-full once a real
# certificate replaces it.
dbtls="$dir/db-listener-tls"
if [ ! -s "$dbtls/cert.pem" ]; then
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required to create development certificates" >&2; exit 1; }
  mkdir -p "$dbtls"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
    -subj "/CN=BastionOS database gateway (development)" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,DNS:db-gateway" \
    -keyout "$dbtls/key.pem" -out "$dbtls/cert.pem" 2>/dev/null
  chmod 644 "$dbtls"/*.pem # read by the non-root gateway container (development only, git-ignored)
  echo "created $dbtls (development certificate for database clients)"
fi

# SSH host key of the gateway (EP-SSH-01): users pin it on first connection,
# so it must survive restarts. Ed25519, PKCS#8 PEM.
key="$dir/ssh_host_ed25519_key"
if [ ! -s "$key" ]; then
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required to create the SSH host key" >&2; exit 1; }
  openssl genpkey -algorithm ed25519 -out "$key" 2>/dev/null
  chmod 644 "$key" # read by the non-root gateway container (development only, git-ignored)
  echo "created $key"
fi
