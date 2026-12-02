# ADR-0086: Pushing account secrets through a privileged account

- Status: Accepted (2026-11-21)
- Date: 2026-11-21
- Extends: [ADR-0070](0070-manual-password-rotation.md) (manual password
  rotation), [ADR-0077](0077-module-rotations.md) (rotations a module
  asks for) and [ADR-0085](0085-ssh-key-rotation.md) (SSH key rotation)

## Context

A rotation signs in as the account it changes, with its current secret.
That leaves two cases out: an account BastionOS knows but whose secret it
does not (just created in the inventory, or found on a target), and an
account that does not exist on the target yet. JumpServer covers both
with "account push": a privileged account of the asset sets the secret,
creating the account first. The parity matrix places it in Secrets
Autopilot (Premium); the P4 gate carried it over to P5.

## Decision

1. **A push is a rotation made through another account.** `POST
   …/accounts/{id}/rotations` and the module API accept
   `via_account_id` and `create_account`. The account it goes through
   must be another active, **privileged** `password` or `ssh_key` account
   of the **same asset** with a stored secret (`409 PUSH_VIA_INVALID`
   otherwise). The rotated account then needs no secret of its own. The
   rest is ADR-0070: one rotation at a time, the pending version at the
   account's own path, the outcomes, the sweep, the audit trail (which
   names `via_account_id` and `create_account`). Migration 0069 adds both
   columns to `account_rotations`.
2. **The decision is for the account the gateway signs in as.** The
   ticket, and a module's claim, are decided for the privileged account:
   the person (or the schedule's owner) needs `connect` on it, as for any
   session on it, and `secrets:write`. The grant carries its credential;
   `rotation.push` names the account whose secret is set, and its new
   secret is wrapped from that account's own path.
3. **Premium.** A console push needs the Secrets Autopilot entitlement
   (`403 MODULE_NOT_ENTITLED`); a module's push is already checked on the
   module API. A plain rotation stays Community.
4. **Administrator on the target.** The gateway runs as root when the
   privileged account is `root`; otherwise through `sudo`: `sudo -n` when
   sudoers allows it without a password, else `sudo -k -S` with the
   privileged account's password on standard input, checked once with
   `true` before any command so that sudo never reads what is meant for
   the command (`sudo_refused` when neither works). The account's name
   must match `^[a-z_][a-z0-9_.-]{0,31}$`, so it is never quoted on a
   command line.
5. **Creating the account.** With `create_account`, a missing account is
   created (`useradd -m`, or BusyBox `adduser -D`); a key account created
   this way gets the password field `*`, not locked, as sshd without PAM
   refuses a locked account's keys. Without it, a missing account fails
   the push (`account_missing`).
6. **Setting the secret.** A password goes through `chpasswd`, the line
   on standard input. A key is added to the account's
   `~/.ssh/authorized_keys` **as that account** (`su -s /bin/sh`), never
   as root in a directory the account controls, with the atomic,
   checked write of ADR-0085 and the comment `bastionos`. Once it signs
   in, the other lines BastionOS wrote there (comment `bastionos`) are
   removed; lines it did not write stay.
7. **Checked by signing in.** The gateway signs in as the account with the
   new secret, the same way and against the host keys just seen.

| Outcome | Reason | Then |
|---|---|---|
| `succeeded` | | the new secret is the account's |
| `succeeded` | `push_not_verified` | `chpasswd` took the password, which does not sign in here (password sign-in refused by sshd, a policy) |
| `succeeded` | `old_key_not_removed` | the earlier keys BastionOS wrote are still listed |
| `failed` | `sudo_refused`, `account_missing`, `account_not_created`, `push_failed`, `push_username_invalid`, `new_key_not_added`, `authorized_keys_unreadable` | nothing of the account's changed |
| `failed` | `new_key_refused`, `verify_unreachable` | the new key's line is removed again |
| `uncertain` | `push_connection_lost` | the connection was cut during `chpasswd` and the new password does not sign in |

8. **Only a gateway that pushes gets one.** Gateways declare
   `account_push` on `/terminal` and `/rotations/claim`. A push presented
   to a gateway without it is refused (`409 GATEWAY_OUTDATED`, the
   rotation failed `gateway_outdated`): an older gateway would change the
   privileged account's own secret. A module's push waits in the queue
   for a gateway that has it.
   When the secret is handed out, the account must still be active and
   the account it goes through still able to push; otherwise the rotation
   fails `push_via_invalid` and nothing is handed out. While a rotation
   of the account is open, a first push included, its credential type
   cannot change (`409 ROTATION_IN_PROGRESS`).
9. **Console.** On an asset, with the entitlement and a privileged
   account, the rotation panel offers **through**: the account itself
   (when it has a secret) or each privileged account, and **create the
   account on the target**. An account without a secret shows **push**.

## Consequences

- An account added to the inventory gets its first secret without anyone
  typing it, and an account can be created on many targets from one
  privileged account per asset.
- Whoever may connect to the privileged account and change secrets may
  set any account's secret on that asset: the privileged flag and the
  policy on that account are what bound it, as JumpServer's.
- A push only needs POSIX `sh`, `id`, `su`, `chpasswd`, `mktemp`, `cat`,
  `wc`, `cksum`, `mv`, and `sudo` unless it signs in as root; tested
  against OpenSSH on Alpine with sudo by password, with and without PAM
  (`TestPushLive`).
- Secrets Autopilot schedules do not push yet: the module API takes
  `via_account_id`, the schedule form does not offer it.

## Alternatives

- **A separate push job and table**: the same states, sweep and audit as a
  rotation, twice.
- **Editing `authorized_keys` as root**: a home the account controls can
  point `.ssh` elsewhere between the check and the write; `su` keeps the
  write within the account's own rights.
- **The password on the `sudo -S` line whatever sudoers says**: with
  `NOPASSWD`, sudo would not read it and the command would.
- **Windows and network devices**: other commands and protocols; later.
