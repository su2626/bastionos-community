# Account secrets (EP-SEC-02, EP-SEC-03)

Status: implemented: storage (EP-SEC-02) and response-wrapped delivery to
gateways (EP-SEC-03). The gateways use it from EP-SSH-01. Manual rotation:
[PASSWORD-ROTATION](PASSWORD-ROTATION.md).

## 1. Model

The password or SSH private key of an inventory account
([INVENTORY](INVENTORY.md)) lives in OpenBao KV v2 ([ADR-0007](../adr/0007-openbao.md)),
never in PostgreSQL, logs, audit events or API responses.

- Path: `orgs/<org_id>/accounts/<account_id>` inside the configured KV v2
  mount (`BASTION_OPENBAO_KV_MOUNT`, default `bastionos-kv`; a
  customer-managed OpenBao may use another mount and a namespace, ADR-0018).
- The account row keeps `secret_ref` (`<path>@<version>`) and
  `secret_updated_at`; the API reports `has_secret` and `secret_updated_at`.
- Material by credential type: a `password` account takes `password`
  (1 to 1024 bytes); an `ssh_key` account takes `private_key` (OpenSSH or
  PEM, up to 16 KiB) and its `passphrase` when the key is encrypted. The
  control plane refuses a key that does not parse, or an encrypted key
  without the right passphrase, so a gateway never receives an unusable
  secret.
- The credential type of an account cannot change while a secret is
  stored (`409 ACCOUNT_HAS_SECRET`): remove the secret first.

## 2. API (write-only)

| Operation | Permission |
|---|---|
| `PUT /orgs/{orgId}/accounts/{accountId}/secret`: store or replace | `secrets:write` (`org_admin`), or `installation:organizations:write` |
| `DELETE /orgs/{orgId}/accounts/{accountId}/secret`: remove | same |

No endpoint returns a secret in clear. The one exception is the export
of the accounts with their secrets (`POST /orgs/{orgId}/account-exports`,
`secrets:export`, [ADR-0132](../adr/0132-encrypted-account-export.md)):
a CSV encrypted with the caller's passphrase (OpenPGP), audited before any
secret is read, from a console session only and with a code of the
caller's authenticator app each time. `org_auditor` sees `has_secret` only.
The web console sets, replaces and destroys secrets from the asset
details ([WEB-CONSOLE](WEB-CONSOLE.md) §4).
Refusals never echo submitted values. Without OpenBao machine
authentication (development), both answer `503 SECRETS_UNAVAILABLE`, as
they do when OpenBao fails; nothing is changed then.

## 3. Consistency

- **Store**: the account row is locked, the new version is written to
  OpenBao, then `secret_ref` and the audit event are committed. Older
  versions are destroyed after the commit, under the account lock again
  and below the version the account records at that moment (never the
  version the request wrote: a delete and a new store in between restart
  the path at version 1, and that secret must survive). A failed write changes nothing;
  if the commit fails, the previous version is still intact and the
  orphan new version is destroyed by the next change. Concurrent stores
  are serialized by the lock, so the recorded version is always the newest.
- **Remove**: under the same lock, every version is destroyed
  (`metadata` delete) before the commit. If the commit then fails, the
  account still claims a secret that no longer exists, which fails safely
  at use, rather than leaving a secret nothing refers to. Removing is
  idempotent and also cleans up an uncommitted write.

## 4. Audit

`bastionos.audit.admin.change/v1`, resource `account`, action `secret.set`
(with `credential_type` and `version`) or `secret.delete`. Never the
material.

## 5. Delivery to gateways (EP-SEC-03)

[ADR-0005](../adr/0005-gateway-authorization.md): the control plane never
holds the material; the gateway that opens the connection receives it once.

1. `inventory.Store.CheckoutSecret` reads the account under a share lock
   (a replacement cannot destroy the version meanwhile), refuses a disabled
   account (`ErrAccountDisabled`) or one without a secret (`ErrNoSecret`),
   and asks OpenBao for the version recorded in `secret_ref` with response
   wrapping (`X-Vault-Wrap-TTL: 60s`). OpenBao keeps the secret in a
   single-use cubbyhole and returns only a wrapping token. A response that
   is not wrapped is dropped (fail closed).
2. The token travels in the gateway's authorization decision
   (`openbao.WrappedSecret`: token, path, version, expiry). Its `String`,
   `GoString` and `LogValue` never show the token.
3. The gateway (`openbao.Client.UnwrapKV`) looks the token up first and
   refuses it, without spending it, unless its creation path is
   `<kv>/data/<path>` of the expected account and its TTL is at most 60 s:
   a token for another secret cannot be passed off as this one. It then
   unwraps it and checks the version. A second unwrap, by anyone, fails
   (`ErrWrapInvalid`); so does an expired token.

   The expected path is the account's own (`orgs/<org>/accounts/<id>`),
   or, when the account follows a reusable account, that template's
   (`orgs/<org>/templates/<id>`, [ADR-0028](../adr/0028-reusable-accounts.md)):
   the decision then names the template in `credential_template_id`, read
   from the account row under the same lock, and the SSH gateway accepts
   only that path; a template path without it, or for another template,
   is refused before unwrapping.

Authorization (policy, asset status, MFA) is the decision's job
(EP-SSH-01); `CheckoutSecret` only hands out what the caller already
allowed. The audit event of a delivery is the session's.

## 6. OpenBao policy

The shipped control plane policy (`controlplane openbao policy`) grants
`create/read/update/delete` on `<kv>/data/orgs/*`, `read/list/delete` on
`<kv>/metadata/orgs/*` and `update` on `<kv>/destroy/orgs/*`; `read` is
used with response wrapping, and in clear only by the encrypted export of
ADR-0132. Gateways never read KV: their policy is
`update` on `sys/wrapping/lookup` and `sys/wrapping/unwrap`, and the
control plane's policy cannot unwrap.

## 7. Tests

- `internal/inventory` `TestAccountSecrets`: material per type (passwords,
  plain and encrypted keys, wrong or missing passphrase), versions
  destroyed, cross-organization refusal, type change refused, OpenBao
  failure changes nothing, idempotent removal, audit without material.
  `TestConcurrentSecretWrites`: eight concurrent stores record the newest
  version and leave only it. `TestCheckoutSecret`: the recorded version is
  wrapped, no secret, disabled account, other organization, OpenBao down.
- `internal/service` `TestAccountSecretEndpoints`: 503 without OpenBao,
  permissions, 404 across organizations, schema refusals that do not echo
  values, reads without the secret, 409 on type change, audit.
- `libs/go/platform/openbao` `TestWrapAndUnwrapKV`,
  `TestUnwrapKVRefusesAnotherSecret`, `TestWrapKVFailsClosed`: wrap TTL and
  version sent, token never formatted or logged, single use, another path
  or a long TTL refused before unwrapping, another version refused, an
  unwrapped answer dropped.
- `internal/vault` `TestOpenBaoKV` and `TestOpenBaoWrappedDelivery`, run by
  `scripts/openbao-integration.sh` against a non-dev OpenBao with TLS, a
  nested namespace, a custom KV mount and only the shipped policies: the
  control plane wraps, cannot unwrap; the ssh-gateway identity unwraps once,
  the second unwrap fails, a token presented for another account is refused
  without being spent, a version mismatch is refused.
