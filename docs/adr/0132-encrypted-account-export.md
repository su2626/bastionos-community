# ADR-0132: Exporting the accounts with their secrets, encrypted

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Amends: [EP-SEC-02](../features/ACCOUNT-SECRETS.md) ("no endpoint
  returns a secret")
- Builds on: [ADR-0055](0055-backup-and-restore.md) (secrets of a backup
  encrypted with a passphrase), [ADR-0028](0028-reusable-accounts.md)
  (reusable accounts)

## Context

Until now the control plane never read an account secret: it stores them
in OpenBao and hands them to the gateways response-wrapped. Customers
still need to take their secrets out: leaving BastionOS, moving an
organization to another bastion, an escrow copy kept off line, an audit
that compares the vault with the bastion. JumpServer and the other PAMs
offer an export of the accounts with their secrets, protected by a
password.

The product owner asked (2026-12-16) for the export of the accounts,
their secrets encrypted with a passphrase as the backups are, in
Community.

## Decision

### 1. A right of its own, never an installation one

A new organization permission, `secrets:export`, held by `org_admin` and
grantable in a custom role (it implies `accounts:read`). It is not held
by `org_operator` (who stores secrets without reading them), and no
installation permission stands for it: an installation administrator
exports an organization's secrets only as one of its administrators.

### 2. Encrypted with the caller's passphrase, as the backups

`POST /orgs/{orgId}/account-exports` takes a passphrase (at least 12
characters) and, optionally, a node (with what is below it) or an asset.
It answers a CSV (asset, address, platform, username, credential type,
privileged, status, description, whether the secret is the reusable
account's, when it was set, password, private key, key passphrase, token,
CA certificate) encrypted with OpenPGP: AES-256, key derived by iterated
and salted SHA-256 (65,011,712 bytes), integrity checked (MDC), no AEAD
packet so that every GnuPG reads it. `gpg -d` or Kleopatra opens it, as
the backups' secrets (ADR-0055). The passphrase is never kept nor logged;
the clear CSV only exists in the encrypting writer's memory.

At most 5,000 accounts per file (`400 TOO_MANY_ACCOUNTS`: export a node
at a time). The answer is built in memory and sent once complete: a
secret that cannot be read fails the whole export (503), since a partial
file would look complete.

### 3. Audited before reading

The export is audited (`accounts` `secrets.export`: filters, account
count, how many have a secret, and their IDs up to 500) in a committed
transaction before the first secret is read. A secret is read in the
version the account records (the template's for an account that follows
its reusable account). The OpenBao policy does not change: the control
plane already had `read` on `<kv>/data/orgs/*`, used until now only with
response wrapping.

### 4. The second factor each time, a console session only

Each export asks again for the caller's second factor: a current code of
their authenticator app (or of RADIUS while RADIUS is the second factor;
no recovery code), checked as panic mode checks it and recorded as used
in the transaction of the audit event, so that a code confirms one
export. A member without an authenticator app is refused
(`403 MFA_REQUIRED`); the event names the method (`second_factor`).

Only a session of the console exports: the operation is marked
`x-bastionos-browser-only`, closed to API tokens, and the handler refuses
any caller without a browser session (`403 BROWSER_SESSION_REQUIRED`).

### 5. Console

Accounts page, "export with secrets", for members holding the right:
optional folder, passphrase twice, code of the authenticator app,
download.

## Consequences

- The control plane can now read account secrets, for this export only.
  Whoever holds `secrets:export`, a session of theirs and their second
  factor can take every secret of the organization: the right is
  `org_admin`'s and each export is audited.
- No migration. One dependency, `github.com/ProtonMail/go-crypto`
  (BSD-3-Clause), for OpenPGP.
- Importing such a file into another bastion is a later item.
