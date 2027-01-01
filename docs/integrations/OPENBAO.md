# OpenBao integration: machine identity, policies and preflight

Status: **implemented** (EP-SEC-01, EP-SEC-04). Decisions:
[ADR-0007](../adr/0007-openbao.md), [ADR-0018](../adr/0018-customer-managed-openbao.md).

## 1. What BastionOS needs from OpenBao

Each Go component logs in with **its own machine identity** and gets **its
own policy**. The policies are generated from the same requirement list the
preflight check uses (`libs/go/platform/openbao/requirements.go`), so they
cannot drift apart. Default-mount versions are committed in
[`deploy/openbao/policies/`](../../deploy/openbao/policies/); CI fails if they
are stale.

| Component | Paths (relative to the BastionOS namespace) | Why |
|---|---|---|
| controlplane | `<kv>/data/orgs/*` create, read, update, delete; `<kv>/metadata/orgs/*` read, list, delete; `<kv>/destroy/orgs/*` update | Privileged account secrets per organization |
| controlplane | `<transit>/keys/recordings` read, update; `…/decrypt/recordings` update | Creates the recording key (aes256-gcm96, **derived**: one key per organization) and decrypts a recording's data key for a replay ([ADR-0023](../adr/0023-session-recordings.md)) |
| controlplane | `<transit>/keys/audit-checkpoints`, `…/sign/…`, `…/verify/…` | Signed audit chain checkpoints |
| controlplane | `<transit>/keys/mfa-seeds` read, update; `…/encrypt/mfa-seeds`, `…/decrypt/mfa-seeds` update | TOTP seeds sealed at rest with `BASTION_MFA_SEAL=openbao`, and seeds sealed before the switch to the default local key ([MFA](../features/MFA.md)); the key is created on first use |
| controlplane (optional) | `<pki>/issuer/+/issue/<role>` and `<pki>/issuers/generate/root/internal` update; `<pki>/issuer/+` read, delete; `<pki>/issuer/+/json` read; `<pki>/key/+` delete | Client certificates of database connections on certificate accounts, issued with response wrapping by each database's own authority, which the control plane creates when an administrator sets it up and removes with the asset ([ADR-0090](../adr/0090-database-client-certificates.md), [ADR-0091](../adr/0091-one-authority-per-database.md)). Missing: a warning at preflight, and certificate accounts are refused |
| controlplane (optional) | `<ssh>/issue/+` and `<ssh>/issuers/import/+` update; `<ssh>/issuer/+` read; `<ssh>/roles/+` create, update | Ephemeral SSH certificates for SSH accounts of type certificate: one issuer and one role `org-<id>` per organization, created when an administrator sets up the organization's authority; each connection gets a fresh key and a 5-minute certificate, with response wrapping ([ADR-0120](../adr/0120-ephemeral-ssh-certificates.md)). Missing: a warning at preflight, and those accounts are refused |
| ssh-gateway, db-gateway | `sys/wrapping/lookup`, `sys/wrapping/unwrap` update | Check what a delivered credential wraps, then unwrap it once ([ACCOUNT-SECRETS](../features/ACCOUNT-SECRETS.md) §5, ADR-0005). Gateways have **no** KV access |
| ssh-gateway, db-gateway | `<transit>/datakey/plaintext/recordings` update | A fresh data key for each recording; gateways cannot decrypt recordings ([ADR-0023](../adr/0023-session-recordings.md)) |
| all | `auth/token/lookup-self`, `renew-self`, `revoke-self`, `sys/capabilities-self` | Token lifecycle and preflight, so roles may use `token_no_default_policy` |

BastionOS never creates mounts, auth methods or policies, and never uses a
root token.

## 2. Setup on a customer-managed OpenBao

Example with a namespace `security/pam` and the default mounts; adapt names
and pass the same values to BastionOS (`BASTION_OPENBAO_*`, Helm
`externalServices.openbao`).

```sh
export BAO_NAMESPACE=security/pam
bao secrets enable -path=bastionos-kv -version=2 kv
bao secrets enable -path=bastionos-transit transit
# Optional: SSH certificates (ADR-0120); BASTION_OPENBAO_SSH_MOUNT="" turns them off.
bao secrets enable -path=bastionos-ssh -max-lease-ttl=15m ssh

# Render and review the policies for your mount layout, then apply them.
for c in controlplane ssh-gateway db-gateway; do
  docker run --rm -e BASTION_OPENBAO_KV_MOUNT=bastionos-kv \
    -e BASTION_OPENBAO_TRANSIT_MOUNT=bastionos-transit \
    ghcr.io/su2626/bastionos/controlplane:<version> openbao policy --component $c > $c.hcl
  bao policy write bastionos-$c $c.hcl
done
```

**Kubernetes (Helm).** The chart creates one ServiceAccount per component
(`<release>-bastionos-<component>`) and projects a 10-minute token with
audience `openbao` (`externalServices.openbao.auth.audience`). Bind one role
per component:

```sh
bao auth enable kubernetes   # configured with your cluster's API and CA
for c in controlplane ssh-gateway db-gateway; do
  bao write auth/kubernetes/role/bastionos-$c \
    bound_service_account_names=<release>-bastionos-$c \
    bound_service_account_namespaces=<namespace> \
    audience=openbao token_policies=bastionos-$c \
    token_no_default_policy=true token_ttl=1h token_max_ttl=24h
done
```

**AppRole (Compose, VMs).** One role per component, then put each
`role_id`/`secret_id` in `deploy/compose/.secrets/openbao_<component>_role_id`
and `…_secret_id` (see `compose.external-openbao.yaml`). The files are re-read
at every login, so an OpenBao Agent can rotate the secret ID.

**JWT and TLS certificates** are also supported (`BASTION_OPENBAO_AUTH_METHOD=jwt|cert`).

**Client certificates to databases** (optional, [ADR-0090](../adr/0090-database-client-certificates.md)).
A PKI mount dedicated to BastionOS and the role the control plane issues
from (`BASTION_OPENBAO_PKI_MOUNT`, default `bastionos-pki`, and
`BASTION_OPENBAO_PKI_ROLE`, default `db-client`; Helm
`externalServices.openbao.pkiMount`, `pkiRole`; an empty mount turns
database client certificates off). The mount needs no root:
each database asset gets its own issuer, `asset-<asset ID>`, which the
control plane generates when an administrator sets up mTLS on the asset
([ADR-0091](../adr/0091-one-authority-per-database.md)). Do not use the
mount for anything else: the control plane may read and delete its
issuers named `asset-…`.

**SSH certificates** (optional, [ADR-0120](../adr/0120-ephemeral-ssh-certificates.md)).
An SSH secrets engine dedicated to BastionOS (`BASTION_OPENBAO_SSH_MOUNT`,
default `bastionos-ssh`; Helm `externalServices.openbao.sshMount`; empty
turns SSH certificates off), with a maximum lease TTL of 15 minutes. Each
organization gets its own issuer and role, `org-<organization ID>`, created
when an administrator sets up the organization's SSH authority. Do not use
the mount for anything else: the control plane rewrites its roles named
`org-…`. Servers are prepared as [SSH-CERTIFICATES](../features/SSH-CERTIFICATES.md) says.

```sh
bao secrets enable -path=bastionos-pki -max-lease-ttl=87600h pki
bao write bastionos-pki/roles/db-client allow_any_name=true enforce_hostnames=false \
  allow_ip_sans=false allowed_uri_sans="" allowed_other_sans="" allow_wildcard_certificates=false \
  server_flag=false client_flag=true key_type=ec key_bits=256 ttl=5m max_ttl=15m \
  no_store=true generate_lease=false require_cn=true organization="BastionOS" \
  allowed_serial_numbers="*" not_before_duration=30s
```

The subject is `O=BastionOS, CN=<user>, serialNumber=<organization ID>`.
The control plane asks for the serialNumber of the account's
organization, and the gateway checks it: without `allowed_serial_numbers`,
OpenBao refuses the issue and certificate accounts are refused with
`credential_unavailable`. Servers check the organization, so that an
administrator of one organization cannot sign in to another's databases
(see [DATABASE-GATEWAY](../features/DATABASE-GATEWAY.md))

To let a full freeze also seal an external OpenBao **dedicated to BastionOS**
(panic mode, ADR-0047), render the control plane's policy with
`openbao policy --component controlplane --allow-seal`: it adds `update`
and `sudo` on `sys/seal`, and `read` on `sys/ha-status`. The bundled
OpenBao gives these rights by itself. Never do this on an OpenBao other applications
use. See [Deployment and HA](../deployment/DEPLOYMENT-AND-HA.md#panic-mode-gateways-cut-off-openbao-sealed).

## 3. Preflight and startup

`<component> openbao check` logs in, calls `sys/capabilities-self` for every
required path and reports, as JSON without any token or secret:

- missing capabilities per path (exit code 1);
- KV mount not of type kv v2, Transit mount not of type transit;
- a token with **root** capabilities (refused: least privilege);
- warnings when the token can also manage policies, mounts or auth methods.

At startup each component runs the same check after logging in (retrying for
`BASTION_OPENBAO_STARTUP_TIMEOUT`, default 60 s) and **refuses to start** if
it fails. When OpenBao does not answer at all (no connection, a timeout,
sealed or 5xx) for 15 s, the component starts degraded instead
([ADR-0057](../adr/0057-start-while-openbao-is-out-of-reach.md)): what
needs OpenBao fails closed, the login goes on in the background, and the
first token passes the same check before any use; a failed check then
stops the component. Afterwards it renews its token, logs in again when the maximum TTL
is reached or the token is revoked, exposes the readiness check
`openbao-auth`, and revokes its token at shutdown.

When `BASTION_OPENBAO_AUTH_METHOD` is unset (only with the bundled dev
OpenBao without bootstrap), only `sys/health` is checked and a warning is
logged.

## 4. Development stack

The bundled dev OpenBao is bootstrapped by the one-shot Compose service
`openbao-bootstrap` exactly like a customer would do it: KV v2 and Transit
mounts, the shipped policies, one AppRole per component
(`token_no_default_policy=true`). Each service mounts only its own
`role_id`/`secret_id`. The root token is a random file in
`deploy/compose/.secrets/` used only by the bootstrap.

## 5. Tests

| Criterion | Test |
|---|---|
| Login per method, namespace header, no credential in errors or reports | `client_test.go` (fake OpenBao API) |
| Missing capabilities, wrong mount type, root token refused, over-privilege warning | `client_test.go` |
| Shipped policies cover every requirement; gateways get no KV access | `TestRenderPolicyMatchesRequirements` |
| Real OpenBao, non-dev, TLS with a private CA, nested namespace, custom mounts and auth mount, `token_no_default_policy`: check passes for the 3 components; the control plane starts ready; a policy missing one capability fails the check and blocks startup | `scripts/openbao-integration.sh` (CI job `openbao integration`) |
| Committed policies equal the generated ones | CI step `policies up to date` |

Kubernetes auth against a real cluster is exercised by `scripts/ha-kind.sh`
(workflow `ha-kind`): OpenBao 2.7 with raft storage, one role per component
bound to its service account, and the Helm chart's preflight. Not covered
yet: JWT and certificate auth against a real server.
