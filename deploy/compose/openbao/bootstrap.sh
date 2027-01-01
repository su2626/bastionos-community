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
out=/identities
# A host that joined a high-availability installation holds no root token
# (ADR-0150): its OpenBao is a member of a cluster that is set up already,
# and it only fetches its services' AppRole credentials, with the join
# token the first host made.
if [ "${BASTION_OPENBAO_JOIN_ONLY:-}" = yes ]; then
  token="$(cat /run/secrets/openbao_join_token 2>/dev/null || true)"
  [ -n "$token" ] || { echo "openbao bootstrap: no .secrets/openbao_join_token on this host" >&2; exit 1; }
else
  token="$(cat /run/secrets/openbao_dev_root_token)"
fi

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

# Sealed by a full freeze: only a restart opens it, on purpose.
if bao status -format=json 2>/dev/null | grep -q '"sealed": *true'; then
  echo "openbao bootstrap: OpenBao is sealed by a full freeze (panic mode): lift the freeze, then run 'sudo bastionos unseal' on each host" >&2
  exit 1
fi

# identities writes the AppRole credentials of each component to /identities.
identities() {
  for c in controlplane ssh-gateway db-gateway; do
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
}

if [ "${BASTION_OPENBAO_JOIN_ONLY:-}" = yes ]; then
  # Kept alive by every host that starts (period below).
  if ! bao token renew >/dev/null 2>&1; then
    # The join token expired (no host started for 32 days) or was
    # revoked. Credentials made before still sign in (their secret IDs do
    # not expire): this host starts with them, even while the first host
    # is down. Only new ones need the token back.
    ok=yes
    for c in controlplane ssh-gateway db-gateway; do
      [ -s "$out/$c/role_id" ] && [ -s "$out/$c/secret_id" ] &&
        BAO_TOKEN= bao write -format=json auth/approle/login role_id=@"$out/$c/role_id" \
          secret_id=@"$out/$c/secret_id" 2>/dev/null | grep -q '"client_token"' || { ok=; break; }
    done
    if [ -n "$ok" ]; then
      echo "openbao bootstrap: the join token is refused (expired or revoked); this host's AppRole credentials still work and are kept. Run 'sudo bastionos apply' on the first host to renew the token" >&2
      exit 0
    fi
    echo "openbao bootstrap: the join token is refused (expired or revoked): run 'sudo bastionos apply' on the first host, then 'sudo bastionos apply' here" >&2
    exit 1
  fi
  identities
  echo "openbao bootstrap: AppRoles of this host ready (cluster member)"
  exit 0
fi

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

# policy prints the shipped policy of a component. This OpenBao serves
# BastionOS alone: its control plane may seal it with a full freeze
# (ADR-0047), a right an external OpenBao gives only on purpose
# (`openbao policy --allow-seal`). Written again at each `up`, so an
# installation made before gets it with its next upgrade.
policy() {
  cat "/policies/$1.hcl"
  [ "$1" = controlplane ] || return 0
  cat <<'HCL'

path "sys/seal" { capabilities = ["update", "sudo"] }
path "sys/ha-status" { capabilities = ["read"] }
HCL
}

for c in controlplane ssh-gateway db-gateway; do
  policy "$c" | bao policy write "bastionos-$c" - >/dev/null
  bao write "auth/approle/role/bastionos-$c" token_policies="bastionos-$c" \
    token_no_default_policy=true token_ttl=1h token_max_ttl=24h secret_id_ttl=0 >/dev/null
done
identities

# The join token (ADR-0150): what a host that joins from the console needs
# of OpenBao, and nothing more. It travels in the shared files in place of
# the root token, which never leaves this host. Periodic: each start of a
# host of the installation renews it, and each start of this one makes it
# again if it expired. A joined host whose token expired keeps the AppRole
# credentials it already has (secret IDs without expiry).
if [ -s /run/secrets/openbao_join_token ]; then
  bao policy write bastionos-join - >/dev/null <<'HCL'
path "auth/approle/role/bastionos-controlplane/role-id" { capabilities = ["read"] }
path "auth/approle/role/bastionos-ssh-gateway/role-id" { capabilities = ["read"] }
path "auth/approle/role/bastionos-db-gateway/role-id" { capabilities = ["read"] }
path "auth/approle/role/bastionos-controlplane/secret-id" { capabilities = ["update"] }
path "auth/approle/role/bastionos-ssh-gateway/secret-id" { capabilities = ["update"] }
path "auth/approle/role/bastionos-db-gateway/secret-id" { capabilities = ["update"] }
path "auth/approle/role/bastionos-controlplane/secret-id/lookup" { capabilities = ["update"] }
path "auth/approle/role/bastionos-ssh-gateway/secret-id/lookup" { capabilities = ["update"] }
path "auth/approle/role/bastionos-db-gateway/secret-id/lookup" { capabilities = ["update"] }
path "auth/token/renew-self" { capabilities = ["update"] }
HCL
  join="$(cat /run/secrets/openbao_join_token)"
  if ! BAO_TOKEN="$join" bao token renew >/dev/null 2>&1; then
    bao token create -id="$join" -policy=bastionos-join -orphan -no-default-policy -period=768h >/dev/null 2>&1 ||
      { echo "openbao bootstrap: creating the join token failed" >&2; exit 1; }
  fi
  unset join
fi
echo "openbao bootstrap: mounts, policies and AppRoles ready"
