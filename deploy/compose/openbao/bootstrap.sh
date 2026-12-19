#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Bootstrap of the bundled OpenBao of the Compose test stack (ADR-0051).
# Mirrors what a customer's OpenBao team does for an external cluster
# (docs/integrations/OPENBAO.md): mounts, the shipped policies, one AppRole
# per component, then hands each component its role_id/secret_id through
# its own sub-directory of the "openbao-identities" volume.
# Runs at each `docker compose up`; idempotent. Never prints a token or
# secret ID.
set -eu

export BAO_ADDR="${BAO_ADDR:-http://openbao:8200}"
token="$(cat /run/secrets/openbao_dev_root_token)"
out=/identities

# A new OpenBao is initialized once. It is unsealed by its static key
# (openbao.hcl), so the recovery key is not kept. The generated root token
# is swapped for the stack's own (the secret file), then revoked, so that
# no token is ever written anywhere else.
#
# A member of a cluster of hosts (ADR-0146) is never initialized here: it
# joins the cluster the first host's OpenBao started, which takes a while.
if [ "${BASTION_OPENBAO_JOIN_ONLY:-}" = yes ]; then
  for _ in $(seq 120); do
    bao status -format=json 2>/dev/null | grep -q '"initialized": *true' && break
    sleep 5
  done
  bao status -format=json 2>/dev/null | grep -q '"initialized": *true' ||
    { echo "openbao bootstrap: this OpenBao did not join the cluster in 10 minutes" >&2; exit 1; }
  for _ in $(seq 60); do
    bao status -format=json 2>/dev/null | grep -q '"sealed": *false' && break
    sleep 2
  done
fi
if bao status -format=json 2>/dev/null | grep -q '"initialized": *false'; then
  init="$(bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json)"
  generated="$(printf '%s' "$init" | sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p')"
  unset init
  for _ in $(seq 30); do
    bao status -format=json 2>/dev/null | grep -q '"sealed": *false' && break
    sleep 1
  done
  BAO_TOKEN="$generated" bao token create -id="$token" -policy=root -orphan -no-default-policy >/dev/null 2>&1
  BAO_TOKEN="$generated" bao token revoke -self >/dev/null
  unset generated
  echo "openbao bootstrap: new OpenBao initialized"
fi
export BAO_TOKEN="$token"

mounted() { bao "$1" list -format=json | grep -q "\"$2/\""; }

mounted secrets bastionos-kv || bao secrets enable -path=bastionos-kv -version=2 kv >/dev/null
mounted secrets bastionos-transit || bao secrets enable -path=bastionos-transit transit >/dev/null
mounted auth approle || bao auth enable approle >/dev/null

# Client certificates of database connections (ADR-0090): a PKI mount
# dedicated to BastionOS and the role the control plane issues from.
# Certificates last minutes and are not stored. Each database gets its own
# authority, an issuer the control plane creates when an administrator
# sets it up (ADR-0091): there is no installation-wide root.
mounted secrets bastionos-pki || bao secrets enable -path=bastionos-pki -max-lease-ttl=87600h pki >/dev/null
# Its warning that the mount has no default issuer is expected: every
# issue names the database's issuer.
bao write bastionos-pki/roles/db-client allow_any_name=true enforce_hostnames=false allow_ip_sans=false \
  allowed_uri_sans="" allowed_other_sans="" allow_wildcard_certificates=false allow_glob_domains=false \
  server_flag=false client_flag=true code_signing_flag=false email_protection_flag=false \
  key_type=ec key_bits=256 ttl=5m max_ttl=15m no_store=true generate_lease=false require_cn=true \
  organization="BastionOS" allowed_serial_numbers="*" not_before_duration=30s >/dev/null 2>&1 ||
  { echo "openbao bootstrap: writing the db-client PKI role failed" >&2; exit 1; }

# Ephemeral SSH certificates (ADR-0120): an SSH mount dedicated to
# BastionOS. Each organization's authority (an issuer) and the role that
# signs with it are created by the control plane when an administrator
# sets the authority up; certificates last minutes.
mounted secrets bastionos-ssh || bao secrets enable -path=bastionos-ssh -max-lease-ttl=15m ssh >/dev/null

for c in controlplane ssh-gateway db-gateway; do
  bao policy write "bastionos-$c" "/policies/$c.hcl" >/dev/null
  bao write "auth/approle/role/bastionos-$c" token_policies="bastionos-$c" \
    token_no_default_policy=true token_ttl=1h token_max_ttl=24h secret_id_ttl=0 >/dev/null
  mkdir -p "$out/$c"
  bao read -field=role_id "auth/approle/role/bastionos-$c/role-id" > "$out/$c/role_id"
  # A secret ID that still works is kept: a new one at each `up` would pile
  # up in the persistent storage.
  if [ ! -s "$out/$c/secret_id" ] || ! bao write -format=json "auth/approle/role/bastionos-$c/secret-id/lookup" \
      secret_id=@"$out/$c/secret_id" 2>/dev/null | grep -q '"data"'; then
    bao write -f -field=secret_id "auth/approle/role/bastionos-$c/secret-id" > "$out/$c/secret_id"
  fi
  chown -R 65532:65532 "$out/$c"
  chmod 0500 "$out/$c"
  chmod 0400 "$out/$c/role_id" "$out/$c/secret_id"
done
echo "openbao bootstrap: mounts, policies and AppRoles ready"
