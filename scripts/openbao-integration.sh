#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Lefeuvre IT Systems
# Integration test of the OpenBao machine identity and preflight (EP-SEC-01,
# EP-SEC-04) against a production-like OpenBao, the way a customer-managed
# cluster looks (ADR-0018):
#   - non-dev server, TLS with a private CA, sealed at start, initialized here
#   - BastionOS lives in a nested namespace (team/pam) with non-default mounts
#     (pam/kv, pam/transit) and a non-default AppRole mount
#   - roles use token_no_default_policy: the shipped policies must suffice
# Then:
#   1. "openbao check" passes for every component with the shipped policy
#   2. the control plane starts, logs in and reports openbao-auth ready
#   2b. the control plane stores, versions and destroys account secrets in KV v2,
#       and hands one version to the ssh-gateway identity as a single-use
#       response-wrapped token
#   3. with a policy missing one capability, "openbao check" fails and names
#      the path, and "serve" refuses to start
#
# Requirements: docker, openssl, curl, jq, go. The root token and unseal key
# stay in a temporary directory and are never printed.
set -euo pipefail

IMAGE="${OPENBAO_IMAGE:-openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9}"
PORT="${OPENBAO_IT_PORT:-18200}"
NAME="bastionos-openbao-it-$$"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
chmod 700 "$work"
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  [ -n "${serve_pid:-}" ] && kill "$serve_pid" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
[ -n "${OPENBAO_IT_DEBUG:-}" ] && trap 'docker logs "$NAME" 2>&1 | tail -20; cleanup' EXIT

step() { printf '\n==> %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

step "build binaries"
for s in controlplane ssh-gateway db-gateway; do
  (cd "$root" && go build -o "$work/bin/$s" "./services/$s/cmd/$s")
done

step "private CA and server certificate"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj "/CN=BastionOS IT CA" -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=openbao.test" -keyout "$work/tls.key" -out "$work/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:openbao.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$work/ext"
openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" -CAcreateserial \
  -days 1 -extfile "$work/ext" -out "$work/tls.crt" 2>/dev/null
mkdir -p "$work/config"
cp "$work/tls.crt" "$work/tls.key" "$work/config/"
cat > "$work/config/config.hcl" <<HCL
ui            = false
disable_mlock = true
storage "inmem" {}
listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/it/tls.crt"
  tls_key_file  = "/it/tls.key"
  tls_min_version = "tls12"
}
api_addr = "https://openbao.test:8200"
HCL
chmod -R a+rX "$work/config"

step "start OpenBao (non-dev, TLS)"
docker run -d --name "$NAME" -p "127.0.0.1:$PORT:8200" -v "$work/config:/it:ro" \
  --cap-drop ALL --security-opt no-new-privileges:true --user 65534:65534 --entrypoint bao \
  "$IMAGE" server -config=/it/config.hcl >/dev/null
ADDR="https://127.0.0.1:$PORT"
bao() { # bao METHOD PATH [JSON] — authenticated call inside the namespace in $NS
  curl -fsS --cacert "$work/ca.pem" -X "$1" -H "X-Vault-Token: $(cat "$work/root")" \
    ${NS:+-H "X-Vault-Namespace: $NS"} "$ADDR/v1/$2" ${3:+-d "$3"}
}
for _ in $(seq 60); do
  curl -sS --cacert "$work/ca.pem" -o /dev/null "$ADDR/v1/sys/health" 2>/dev/null && break
  sleep 1
done

step "initialize and unseal"
curl -fsS --cacert "$work/ca.pem" -X PUT "$ADDR/v1/sys/init" -d '{"secret_shares":1,"secret_threshold":1}' > "$work/init.json"
jq -r .root_token "$work/init.json" > "$work/root"
jq -r '.keys[0]' "$work/init.json" > "$work/unseal"
curl -fsS --cacert "$work/ca.pem" -X PUT "$ADDR/v1/sys/unseal" -d "{\"key\":\"$(cat "$work/unseal")\"}" >/dev/null

step "namespace team/pam, mounts pam/kv (kv v2), pam/transit, auth approle-bastion"
NS="" bao POST sys/namespaces/team '{}' >/dev/null
NS="team" bao POST sys/namespaces/pam '{}' >/dev/null
export NS="team/pam"
bao POST sys/mounts/pam/kv '{"type":"kv","options":{"version":"2"}}' >/dev/null
bao POST sys/mounts/pam/transit '{"type":"transit"}' >/dev/null
bao POST sys/auth/approle-bastion '{"type":"approle"}' >/dev/null
# Client certificates of database connections (ADR-0090, ADR-0091): the
# role only; each database's authority is made by the control plane.
bao POST sys/mounts/pam/pki '{"type":"pki","config":{"max_lease_ttl":"87600h"}}' >/dev/null
bao POST pam/pki/roles/db-client '{"allow_any_name":true,"enforce_hostnames":false,"allow_ip_sans":false,"server_flag":false,"client_flag":true,"key_type":"ec","key_bits":256,"ttl":"5m","max_ttl":"15m","no_store":true,"require_cn":true,"organization":"BastionOS","allowed_serial_numbers":"*","not_before_duration":"30s"}' >/dev/null

export BASTION_OPENBAO_CA_FILE="$work/ca.pem"
export BASTION_OPENBAO_NAMESPACE="team/pam"
export BASTION_OPENBAO_AUTH_METHOD=approle
export BASTION_OPENBAO_AUTH_MOUNT=approle-bastion
export BASTION_OPENBAO_KV_MOUNT=pam/kv
export BASTION_OPENBAO_TRANSIT_MOUNT=pam/transit
export BASTION_OPENBAO_PKI_MOUNT=pam/pki
export BASTION_LOG_FORMAT=text
# The certificate is issued to openbao.test: verify against that name.
export BASTION_OPENBAO_TLS_SERVER_NAME=openbao.test
export BASTION_OPENBAO_ADDR="https://127.0.0.1:$PORT"

apply_policy() { # component file
  bao PUT "sys/policies/acl/bastionos-$1" "$(jq -n --rawfile p "$2" '{policy:$p}')" >/dev/null
}

step "apply shipped policies and create one AppRole per component"
for c in controlplane ssh-gateway db-gateway; do
  "$work/bin/controlplane" openbao policy --component "$c" > "$work/$c.hcl"
  apply_policy "$c" "$work/$c.hcl"
  bao POST "auth/approle-bastion/role/bastionos-$c" \
    "{\"token_policies\":[\"bastionos-$c\"],\"token_no_default_policy\":true,\"token_ttl\":\"1h\",\"token_max_ttl\":\"4h\",\"secret_id_ttl\":\"1h\"}" >/dev/null
  bao GET "auth/approle-bastion/role/bastionos-$c/role-id" | jq -r .data.role_id > "$work/$c.role_id"
  bao POST "auth/approle-bastion/role/bastionos-$c/secret-id" '{}' | jq -r .data.secret_id > "$work/$c.secret_id"
done
# Transit keys are created by the operator here; the control plane may also
# create them itself (its policy allows update on keys/<name>).
bao POST pam/transit/keys/recordings '{"type":"aes256-gcm96","derived":true}' >/dev/null
bao POST pam/transit/keys/audit-checkpoints '{"type":"ed25519"}' >/dev/null
bao POST pam/transit/keys/mfa-seeds '{"type":"aes256-gcm96"}' >/dev/null

use_role() {
  export BASTION_OPENBAO_AUTH_ROLE="bastionos-$1"
  export BASTION_OPENBAO_APPROLE_ROLE_ID_FILE="$work/$1.role_id"
  export BASTION_OPENBAO_APPROLE_SECRET_ID_FILE="$work/$1.secret_id"
}

step "1. preflight passes for every component"
for c in controlplane ssh-gateway db-gateway; do
  use_role "$c"
  "$work/bin/$c" openbao check > "$work/check-$c.json" || { cat "$work/check-$c.json"; fail "$c check"; }
  jq -e '.ok == true and .login == "ok"' "$work/check-$c.json" >/dev/null || fail "$c report"
  if grep -q "$(cat "$work/$c.secret_id")" "$work/check-$c.json"; then fail "$c report leaks the secret_id"; fi
  echo "$c: ok ($(jq '.paths | length' "$work/check-$c.json") paths)"
done
jq -e '[.mounts[] | select(.ok)] | length == 2' "$work/check-controlplane.json" >/dev/null || fail "mount types"

step "2. control plane starts with its machine identity"
use_role controlplane
BASTION_HTTP_ADDR=127.0.0.1:18080 "$work/bin/controlplane" serve > "$work/serve.log" 2>&1 &
serve_pid=$!
for _ in $(seq 30); do
  curl -fsS http://127.0.0.1:18080/readyz > "$work/ready.json" 2>/dev/null && break
  sleep 1
done
jq -e '.checks["openbao-auth"] == "ok" and .checks.openbao == "ok"' "$work/ready.json" >/dev/null || { cat "$work/serve.log"; fail "readiness"; }
kill "$serve_pid"; wait "$serve_pid" || true; serve_pid=""
echo "serve: ready with openbao-auth ok"
if grep -qE '(hvs|s)\.[A-Za-z0-9]{20,}' "$work/serve.log"; then fail "token in logs"; fi

step "2b. account secrets: write, destroy superseded versions, remove (EP-SEC-02); wrapped delivery to a gateway (EP-SEC-03); recording data keys (EP-SSH-04)"
(cd "$root/services/controlplane" && BASTION_TEST_OPENBAO=1 \
  BASTION_TEST_GATEWAY_ROLE_ID_FILE="$work/ssh-gateway.role_id" BASTION_TEST_GATEWAY_SECRET_ID_FILE="$work/ssh-gateway.secret_id" \
  go test -count=1 -v -run 'TestOpenBaoKV|TestOpenBaoWrappedDelivery|TestOpenBaoRecordingKeys|TestOpenBaoCheckpointSigner|TestOpenBaoDatabaseAuthorities' ./internal/vault/) \
  || fail "account secrets against OpenBao"

step "3. missing capability is reported and blocks startup"
awk 'BEGIN{skip=0} /path "pam\/transit\/sign\/audit-checkpoints"/{skip=3} {if(skip>0){skip--; next} print}' \
  "$work/controlplane.hcl" > "$work/controlplane-reduced.hcl"
apply_policy controlplane "$work/controlplane-reduced.hcl"
bao POST "auth/approle-bastion/role/bastionos-controlplane/secret-id" '{}' | jq -r .data.secret_id > "$work/controlplane.secret_id"
if "$work/bin/controlplane" openbao check > "$work/check-reduced.json"; then fail "check passed without sign capability"; fi
jq -e '.problems | any(contains("pam/transit/sign/audit-checkpoints: missing update"))' "$work/check-reduced.json" >/dev/null \
  || { cat "$work/check-reduced.json"; fail "problem not reported"; }
echo "check: fails and names the missing path"
if BASTION_HTTP_ADDR=127.0.0.1:18081 BASTION_OPENBAO_STARTUP_TIMEOUT=10s timeout 60 "$work/bin/controlplane" serve > "$work/serve2.log" 2>&1; then
  fail "serve started without a required capability"
fi
grep -q "openbao preflight failed" "$work/serve2.log" || { cat "$work/serve2.log"; fail "startup error message"; }
echo "serve: refuses to start"

printf '\nOpenBao integration: all checks passed\n'
