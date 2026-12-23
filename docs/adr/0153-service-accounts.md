# ADR-0153: Service accounts

- Status: Accepted (2026-12-21)
- Date: 2026-12-21
- Extends: [ADR-0070](0070-manual-password-rotation.md),
  [ADR-0077](0077-module-rotations.md),
  [ADR-0085](0085-ssh-key-rotation.md) and
  [ADR-0086](0086-account-push.md)

## Context

A push (ADR-0086) sets an account's secret through a privileged account of
the same asset, and is decided for that privileged account: whoever
rotates needs `connect` on it. The privileged account is then also one a
person may open a shell on, and the one rotations depend on is whichever
privileged account someone picks. The product owner asked for a dedicated
account on each server, its secret (an SSH key or a password) in OpenBao,
from which BastionOS organizes the rotations, marked as a service account
so that it is never offered to users and stays internal.

## Decision

1. **The mark.** `accounts.service_account` (migration 0104), set on
   creation or by `PATCH`. A service account is privileged and signs in
   with an SSH certificate OpenBao signs for each connection (type
   `certificate`, ADR-0120, five minutes, on a server that trusts the
   organization's SSH authority), or with a password or an SSH key of its
   own: never a reusable account's shared secret (ADR-0028), so one secret
   opens one asset (`400 SERVICE_ACCOUNT_INVALID`). A push may go through
   a certificate service account, which has no stored secret; its sudo
   needs no password. An asset has at most one active
   (`409 SERVICE_ACCOUNT_EXISTS`). Its secret lives in OpenBao KV like any
   account's, never in the database.
2. **Never offered to a person.** The access decision refuses a service
   account whatever the policies say (`service_account`): no shell, files,
   desktop, SQL workbench, ad hoc command, database token, guest link or
   account scan opens on it. My access, a member's access and the reach
   reports leave it out, and the module catalog leaves it out unless a
   module asks for it (`service_accounts`, Secrets Autopilot only).
3. **BastionOS's own connection.** A rotation that signs in as a service
   account is an internal connection (`access.Request.Internal`, set by
   the control plane from the rotation, never from a gateway): no policy
   is asked for the service account, the states of the organization, the
   user, the asset and the account are. A push through it is decided for
   the account it changes: the person (or the schedule's owner) needs
   `connect` on that account, and `secrets:write`, at the request and
   again when the gateway redeems the ticket or claims the rotation. Its
   own rotation needs `secrets:write` only. The connection holds no
   policy (nothing names the service account), the audit decision says
   `internal` and names the account it was decided for.
4. **Its secret rotates at once.** When a person stores a service
   account's secret, or makes an account with a secret a service account,
   the control plane queues the rotation of that secret by the account
   itself (a certificate service account has none), as that person (module `service-accounts` in the queue of
   module rotations): the password or key a person typed is replaced by
   one nobody saw. Later rotations are those of the schedules that cover
   it, or a manual one.
5. **Pushes go through it.** The console offers the asset's service
   account first in **through**. Secrets Autopilot schedules ask the core
   to push through the service account of each account's asset
   (`via_service_account`), when it has one (with a stored secret, or a
   certificate) and the
   asset is a Linux, Unix or Windows host; otherwise the account rotates
   by itself, as before.
6. **Installing it.** A push to a service account through another
   privileged account of the asset (root, an admin with sudo), with
   **create the account on the target**, creates it, sets its secret and
   writes `/etc/sudoers.d/bastionos-<name>` (`<name> ALL=(ALL) NOPASSWD:
   ALL`, checked by `visudo -cf`, through a temporary file sudo ignores),
   before its secret: `sudoers_not_written` fails the push otherwise. A
   service account prepared by other means (Ansible, a VM template) is
   simply declared, with its secret; a certificate service account always
   is (the account, its sudoers line and `TrustedUserCAKeys` set on the
   server, ADR-0120).

## Consequences

- One account per server holds the right to change the others' secrets,
  and no person can use it: a policy cannot widen who gets root through
  it.
- A service account has root's power on its asset: setting any account's
  password is root's power already, and the push runs `sh` through sudo,
  so a narrower sudoers line would not hold. Its secret, rotated at once
  and by the schedules, is what protects it.
- A gateway older than this change creates the account without the
  sudoers file: pushes through it then fail `sudo_refused`.

## Alternatives

- **A policy that grants the service account to nobody**: the next policy
  on the asset or its folder would grant it.
- **A command-limited sudoers line (`chpasswd`)**: the push creates
  accounts and edits `authorized_keys` through `sh`; `chpasswd` alone
  still sets root's password.
- **The service account deciding nothing (no decision for the account it
  changes)**: anyone with `secrets:write` would set the secret of any
  account, those they may not connect to included.
