# Manual password and SSH key rotation

Status: implemented (Community, P3), [ADR-0070](../adr/0070-manual-password-rotation.md);
SSH keys (P5), [ADR-0085](../adr/0085-ssh-key-rotation.md), §9.
Scheduled rotation (§8), rotation through a privileged account,
databases and Windows: Secrets Autopilot (Premium, P4).

## 1. What it does

An administrator changes the password of an account on its target from the
console (asset details, **rotation** on a password account whose password
is in the vault). BastionOS generates a random password, has the SSH
gateway set it on the target with `passwd`, checks that it signs in, and
keeps it in OpenBao. Nobody sees it: not the administrator, not the
console, not the control plane.

## 2. Who may rotate

- `secrets:write` in the organization (`org_admin`), and
- as a member, an access policy that allows `connect` on the account now:
  rotating signs in on the target. The decision is made again, and audited,
  when the gateway takes the rotation.

Not through an external access portal. A gateway of a previous version refuses it.

## 3. API

| Operation | |
|---|---|
| `POST /orgs/{orgId}/accounts/{accountId}/rotations` (`{"length": 16..64}`; absent, the length of the account's template, else 24, ADR-0154) | begins a rotation: `201` with the rotation (`pending`) and a single-use ticket (30 s); `403 ACCESS_DENIED` without access to connect; `409 ROTATION_IN_PROGRESS`, `409 NOT_ROTATABLE` (not an active password account with a stored password); `503 SECRETS_UNAVAILABLE` |
| `GET …/rotations` | the 20 latest, newest first |
| `POST …/rotations/{rotationId}/resolve` (`{"password": "new" \| "old"}`) | which password the target holds after an `uncertain` rotation; `409 ROTATION_STATE` otherwise |

While a rotation is pending or running, `PUT` and `DELETE …/secret` answer
`409 ROTATION_IN_PROGRESS`; an uncertain rotation is superseded by them.

## 4. Flow

1. The control plane writes the new password to the account's own path as
   a new KV version, without changing `secret_ref`, and records the rotation
   (`pending`, `secret.rotation.start` audited).
2. The console presents the ticket on the gateway's WebSocket
   (`{"type":"start","ticket":…}`). Redeeming it marks the rotation
   `running`, once; the connection is decided as a terminal's, and the
   grant carries the current password and the new one, wrapped.
3. The gateway signs in with the current password, runs
   `env LC_ALL=C LANG=C passwd` in a terminal without echo, and answers the
   prompts: the current password when asked, the new one twice. A third
   request for a new password (refused for its quality), a second request
   for the current one (wrong), more than four prompts, 64 KiB of output or
   one minute stop it.
4. passwd exited 0: the gateway signs in again with the new password,
   through the same jump host or connector, against the host keys it just
   saw.
5. It reports the outcome on the connection
   (`POST /gateway/v1/connections/{id}/rotation`) and tells the browser
   `{"type":"rotation","outcome":…,"reason":…}`, then `exit`.

The browser never receives terminal output. Nothing is recorded.

Once the new password went twice, passwd being cut short (connection
lost, time out, an unexpected prompt or too much output) does not make
the rotation fail: the gateway signs in with the new password, then the
old one, and only which one works decides; when neither settles it, the
rotation is `uncertain`. The browser is told `succeeded` only once the
control plane acknowledged it; otherwise it is told `uncertain`
(`not_reported`), as the sweep then records it.

## 5. Outcomes

| Outcome | When | Then |
|---|---|---|
| `succeeded` | the new password signs in | it becomes the account's secret (`secret_ref`), the account stops following a reusable account, older versions are destroyed |
| `failed` | passwd refused or failed before taking the new password; or the new one is refused while the old one still signs in; or the rotation never ran | the new version is destroyed; the account keeps its secret |
| `uncertain` | the new password was sent twice and the outcome is unknown (connection lost, check unreachable) | the new version is kept until an administrator resolves it |
| `superseded` | the secret was replaced or removed while uncertain | the replacement wins |

Reasons: `passwd_refused`, `passwd_failed`, `passwd_unexpected_prompts`,
`passwd_timeout`, `passwd_connection_lost`, `new_password_refused`,
`verify_unreachable`, `credential_unavailable`, the connection's refusal
(`access_denied`, `gateway_outdated`, `relay_refused`, …),
`ticket_expired`, `gateway_lost`, `resolved_new`, `resolved_old`.

Each control plane sweeps every minute: a rotation still `pending` after
its ticket expired fails; one `running` for 15 minutes becomes `uncertain`
(`gateway_lost`) when a gateway took it, `failed` otherwise.

## 6. Audit

`bastionos.audit.admin.change/v1`, resource `account`: `secret.rotation.start`
(rotation and version), `secret.rotate` (result, reason, connection,
version when it succeeded), by the requester, the gateway or the
administrator who resolved it; `secret.set` and `secret.delete` name the
rotation they supersede. The connection itself is audited as any
(`access.decision`, session start and end). Never a password.

## 7. Tests

- `internal/service` `TestPasswordRotation`: permissions and access, one
  at a time, secret changes refused meanwhile, an outdated gateway, the
  grant's two credentials, each outcome, resolution, supersession, the
  sweep, the audit trail without passwords.
- `internal/proxy` (gateway): passwd prompts of Debian, RHEL, Alpine, old
  Ubuntu, root, refusals (`TestPasswdDialog`); `TestRunPasswdLive` against
  an OpenSSH server when `BASTION_ROTATION_TARGET` is set.
- End to end (`scripts/ssh-e2e.sh`): a rotation on `rotation-target`
  through the console's WebSocket, then a terminal that signs in with the
  account's secret, now the new password.
- Console: `AssetDetail.test.tsx` (resolve, rotate, progress).

## 8. Rotations a module asks for (ADR-0077)

Secrets Autopilot (premium) schedules rotations; for each one due it asks
the core on the module API, as the schedule's owner:

| Route (internal listener, `module/secrets-autopilot` only) | Answer |
| --- | --- |
| `POST /module/v1/orgs/{org}/rotations {account_id, user_id, length, reference}` | `201` the rotation, `pending`; `403 MODULE_NOT_ENTITLED`, `USER_NOT_ALLOWED` (no `secrets:write`), `ACCESS_DENIED` (with the decision's reason); `404`; `409 ROTATION_IN_PROGRESS`, `NOT_ROTATABLE`; `503 UNAVAILABLE` without OpenBao |
| `GET /module/v1/orgs/{org}/rotations/{id}` | the rotation: status, reason, reference, times; never a password |

The rotation waits without a ticket. Each SSH gateway runs
`BASTION_SSH_ROTATION_WORKERS` claimers (default 2, 0 for none) on
`POST /internal/v1/gateway/rotations/claim`: the oldest waiting rotation
is marked `running`, the connection is decided again for the owner (no
console session, no source address), and the gateway gets the same grant
of mode `rotate` as for a ticket, then changes the password and reports
as in §3 and §4. A rotation that cannot run fails at once
(`user_inactive`, `access_denied`, `connection_refused`,
`credential_unavailable`); one no gateway claims within 10 minutes fails
(`no_gateway`). `secret.rotation.start` names the module and its
reference, with the module as actor.

Tests: `internal/service` `TestModuleRotations` (who may ask, the claim,
a decision refused at claim time, the sweep, the audit trail); gateway
`TestRunRotations` (claims after a failure, a grant that is not a
rotation refused and reported).

## 9. SSH keys (ADR-0085)

**rotation** on an `ssh_key` account whose key is in the vault, or a
module's rotation of one, works as above with a key instead of a password:

1. The control plane writes a new Ed25519 key (OpenSSH format, no
   passphrase) as the pending version; `length` is ignored. The grant's
   `rotation.new_password` carries it, wrapped.
2. The gateway signs in with the current key and reads
   `~/.ssh/authorized_keys` (at most 256 KiB). For each line of the
   current key it adds a line for the new key with the same options and
   the comment `bastionos`; the other lines are kept as they were.
3. The file is replaced atomically: `sh -c` writes standard input to a
   `mktemp` file beside it (umask 077), checks its size and that the file
   still has the `cksum` of what was read (else the edit is made again,
   three times at most), then `mv`s it over the file. A symbolic link is
   refused. No key is on a command line.
4. The gateway signs in with the new key, the same way and against the
   host keys just seen, and over that connection removes the current
   key's lines.

| Outcome | Reason | Then |
|---|---|---|
| `succeeded` | | the new key is the account's secret |
| `succeeded` | `old_key_not_removed` | the same; the current key's lines are still in the file |
| `failed` | `authorized_keys_unreadable`, `current_key_not_listed`, `new_key_not_added` | nothing changed on the target |
| `failed` | `new_key_refused`, `verify_unreachable` | the new key's lines are removed again; the current key still signs in |

A key rotation is never `uncertain`. Gateways declare `key_rotations` on
`/terminal` and `/rotations/claim`; a ticket for a key account presented
to one without it fails (`gateway_outdated`), and a module's key rotation
waits for one that has it. A Secrets Autopilot schedule rotates keys when
its `credential_types` includes `ssh_key` (default `[password]`).

Tests: `internal/service` `TestKeyRotation` (the pending key, an outdated
gateway, the ticket and the claim, the audit trail without keys);
gateway `TestRotateKey` (options kept, other lines kept, a new key
refused, a key not listed, a write cut short) and `TestAddDropKey`;
`TestKeyCommandsLive` against an OpenSSH server when
`BASTION_ROTATION_KEY_TARGET` is set; end to end on `key-target`
(`scripts/ssh-e2e.sh`), which signs in by key only; console
`AssetDetail.test.tsx`.

## 10. Account push (ADR-0086)

With `via_account_id`, a rotation is made through another account of the
same asset: active, privileged, `password` or `ssh_key`, with a stored
secret. The rotated account then needs no secret of its own, and with
`create_account` it is created on the target when missing. A console push
needs the Secrets Autopilot entitlement; the module API takes the same
fields.

1. The ticket (or a module's claim) is decided for the privileged
   account: `connect` on it, and `secrets:write`. The grant carries its
   credential and `rotation.push` (the account, its username and type,
   `create`).
2. The gateway signs in as the privileged account and becomes root: as
   `root` itself, `sudo -n` when allowed, else `sudo -k -S` with its
   password on standard input, checked with `true` first.
3. It checks the account exists (`id -u`), or creates it (`useradd -m`,
   or BusyBox `adduser -D`; a key account so created gets `*`, not
   locked).
4. A password: `chpasswd`, the line on standard input. A key: added to
   the account's `authorized_keys` as the account (`su -s /bin/sh`),
   atomically as in §9, with the comment `bastionos`.
5. It signs in as the account with the new secret, the same way and
   against the host keys just seen. For a key, the other lines with the
   comment `bastionos` then go; lines BastionOS did not write stay.

| Outcome | Reason | Then |
|---|---|---|
| `succeeded` | | the new secret is the account's |
| `succeeded` | `push_not_verified` | `chpasswd` took the password; it does not sign in here (sshd refuses passwords, a policy) |
| `succeeded` | `old_key_not_removed` | earlier keys BastionOS wrote are still listed |
| `failed` | `sudo_refused`, `account_missing`, `account_not_created`, `push_failed`, `push_username_invalid`, `new_key_not_added`, `authorized_keys_unreadable` | nothing of the account's changed |
| `failed` | `new_key_refused`, `verify_unreachable` | the new key's line is removed again |
| `uncertain` | `push_connection_lost` | cut during `chpasswd`, and the new password does not sign in |

Gateways declare `account_push` on `/terminal` and `/rotations/claim`; a
push presented to one without it fails (`gateway_outdated`), since an
older gateway would change the privileged account's own secret.

Tests: `internal/service` `TestAccountPush` (the entitlement, the
privileged account checked, the decision made for it, an outdated
gateway, the grant, the module's claim); gateway `TestPushPassword`
(sudo with and without a password, as root, no sudo, a missing account,
one created, `chpasswd` refusing, a password not checked),
`TestPushKey` (earlier keys replaced, lines by hand kept, an account
created, a new key refused and removed, a name refused before anything
runs) and `TestPushLive` against OpenSSH when `BASTION_PUSH_TARGET` is
set; console `AssetDetail.test.tsx`.

## 11. Windows and databases (ADR-0139)

The method follows the asset's platform:

| Platform | Method | Made by |
|---|---|---|
| Linux, Unix, macOS, network devices | `passwd`, keys in `authorized_keys` | SSH gateway |
| Windows (with the `ssh` protocol, OpenSSH for Windows) | PowerShell script (`NetUserChangePassword`; push sets a local account with `SetPassword`) | SSH gateway |
| PostgreSQL, MySQL, MariaDB, MongoDB | the account changes its own password | database gateway |
| SQL Server (Enterprise build) | `ALTER LOGIN … OLD_PASSWORD` (SQL logins) | database gateway |
| Oracle Database, Redis, ClickHouse, Kubernetes, web interfaces | not rotated (`409 NOT_ROTATABLE`) | |

- Windows: passwords only (no SSH keys); a domain account changes on its
  domain, without administrator rights; push only for local accounts.
  Reasons: `password_policy`, `current_password_refused`,
  `windows_shell_unavailable`, `windows_change_failed`,
  `windows_connection_lost`.
- Databases rotate only on a Secrets Autopilot schedule that ticks
  **Databases**; the console's rotation button is for hosts. The database
  gateway runs `BASTION_DB_ROTATION_WORKERS` claimers (default 2, 0 turns
  them off), signs in as the account through the same upstream TLS as a
  session, changes the password, then signs in with the new one. Reasons:
  `sign_in_refused`, `statement_refused`, `server_unreachable`,
  `server_tls_unverified` (MySQL, MariaDB and MongoDB need verified TLS to
  the server, `verify-full`, as the statement carries the new password), `change_connection_lost`,
  `new_password_refused`, `verify_unreachable`.
- MongoDB accounts need the `changeOwnPassword` action on their
  authentication database.
- Schedules: `systems` (`unix`, `windows`, `database`), `[unix]` for those
  saved before; a new schedule in the console ticks all three.

## 12. Service accounts (ADR-0153)

A **service account** is the account BastionOS keeps on an asset to set
the secrets of its other accounts. Mark it on the account (**service
account**, in the asset's accounts): privileged, one per asset. On a
server that trusts the organization's SSH authority it signs in with a
certificate OpenBao signs for each connection (type certificate,
ADR-0120): nothing stored, nothing to rotate. Elsewhere it has a password
or an SSH key of its own, in OpenBao like any account's.

- Nobody opens it: every access decision refuses it, whatever the
  policies say, and My access never lists it.
- A rotation through it is decided for the account it changes (`connect`
  on that account and `secrets:write`); its own rotation needs
  `secrets:write` only.
- When a person stores its password or key, BastionOS rotates it at once
  by the account itself, so the one typed is not the one in use.
- The rotation panel offers it first in **through**; Secrets Autopilot
  schedules push through the service account of each asset that has one.
- **Installing it**: declare it on the asset (username, key or password,
  service account), then push to it through root or another privileged
  account with **create the account on the target**: the gateway creates
  it, writes `/etc/sudoers.d/bastionos-<name>` (sudo without a password),
  then sets its secret. Or prepare it on the server by other means and
  only declare it: always the case of a certificate service account (the
  account, its sudoers line and `TrustedUserCAKeys`).

Acceptance: `TestServiceAccount` (creation rules, My access, ticket
refused, push decided for the changed account, its own rotation without
any policy, catalog, installation through root, push through a
certificate service account); the sudoers script was
run against a host with `visudo`.

