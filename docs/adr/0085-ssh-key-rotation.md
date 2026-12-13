# ADR-0085: Rotating SSH keys through the SSH gateway

- Status: Accepted (2026-11-21)
- Date: 2026-11-21
- Extends: [ADR-0070](0070-manual-password-rotation.md) (manual password
  rotation) and [ADR-0077](0077-module-rotations.md) (rotations a module
  asks for)

## Context

Rotation changed passwords only: an `ssh_key` account kept the key it was
given, often for years, and copies of it live wherever it was generated.
JumpServer rotates keys too; the P4 roadmap left keys for later, a
carry-over of P5. A key differs from a password in two ways that shape the
design. The target does not hold a secret, it holds a list
(`~/.ssh/authorized_keys`), whose lines may carry options that restrict
the key (`from=`, `command=`, `restrict`, `no-pty`...). And no single
command changes it: whatever the gateway does, it edits a file.

## Decision

1. **Same flow as a password.** `POST …/accounts/{id}/rotations` and the
   module API accept `ssh_key` accounts. The control plane generates a new
   **Ed25519** key (OpenSSH format, no passphrase: it lives in OpenBao only)
   and writes it as the pending version of the account's own secret; the
   rest is ADR-0070: one rotation at a time, the ticket or the module's
   claim, the decision made again, the wrapped secret handed in
   `rotation.new_password` (the field keeps its name), the outcomes, the
   sweep, the audit trail. `length` is ignored for a key.
2. **The new key is added before the old one goes.** The gateway signs in
   with the current key and reads `~/.ssh/authorized_keys`. Each line that
   holds the current key gets a twin with the new key and **the same
   options**, ending in the comment `bastionos`; every other line is kept
   byte for byte. The gateway then signs in with the new key, through the
   same jump host or connector, against the host keys it just saw. Only
   then, over that new connection, are the current key's lines removed.
   The account is never left without a key that signs in.
3. **Writes are atomic and checked.** The file is written through
   `sh -c` whatever the account's shell: the content comes on standard
   input to a `mktemp` file next to it (mode 0600), its size is compared
   with what was sent, and only then is it moved over the file. A write cut
   short leaves the file as it was; a symbolic link is refused. An edit
   made meanwhile is not lost: just before the move, the file's POSIX
   `cksum` must still be the one of what was read, otherwise the edit is
   made again from what the file now holds (three attempts). No key is
   ever on a command line, and nothing the target prints reaches the
   browser.
4. **Outcomes.** `succeeded`: the new key signs in (reason
   `old_key_not_removed` when the current key's lines could not be
   removed: the account still works, an administrator removes them).
   `failed`: the file could not be read (`authorized_keys_unreadable`),
   holds no line of the current key (`current_key_not_listed`: the key
   comes from elsewhere, such as `AuthorizedKeysFile` or a forced command),
   could not be written (`new_key_not_added`), or the new key did not sign
   in (`new_key_refused`, `verify_unreachable`); the new key's lines are
   then removed again, the current key untouched. A key rotation is never
   `uncertain`: the current key keeps working until the new one is proven.
5. **Only a gateway that rotates keys gets one.** Gateways declare
   `key_rotations` on `/terminal` and `/rotations/claim`. A ticket for a
   key account presented to a gateway without it is refused
   (`409 GATEWAY_OUTDATED`, the rotation failed `gateway_outdated`);
   a module's key rotation is left in the queue for a gateway that has it,
   and the claim reads past them (up to the queue's 100 oldest) to the
   password rotations behind.
6. **Console.** The **rotation** button appears on key accounts too; the
   panel says what happens to `authorized_keys`. A schedule's form has two
   boxes, password accounts (ticked by default) and SSH key accounts.

## Consequences

- Key accounts rotate in Community (manual) and through Secrets Autopilot
  when a schedule includes them: schedules gain `credential_types`
  (`password`, `ssh_key`), `[password]` by default, so an upgrade rotates
  no key by surprise.
- A key shared through a reusable account (ADR-0028) is replaced on this
  target only, for this account, which then stops following the shared
  secret, as for a password.
- Options on the current key's lines are carried over; options a policy
  outside the file imposes (sshd `Match` blocks) are not BastionOS's to
  change.
- Only POSIX `sh`, `mktemp`, `cat`, `wc` and `mv` are needed on the
  target; tested against OpenSSH 10.3 on Alpine (end to end, and
  `TestKeyCommandsLive`).

## Alternatives

- **Remove the old key first, or replace it in place**: one step, but a
  failed check would leave the account without a key that signs in.
- **Edit the file with `sed` or `grep -v` on the target**: quoting keys on
  a command line, and options lost or mangled; parsing in the gateway
  keeps every other line as it was.
- **RSA or ECDSA keys**: Ed25519 is accepted by every OpenSSH since 6.5
  and by the gateway's own client; another type can come with a setting
  if a customer needs one.
- **SSH certificates signed by OpenBao** instead of keys: declined for now
  by the product owner; added since as an account type of its own
  ([ADR-0120](0120-ephemeral-ssh-certificates.md)), keys and their
  rotation unchanged.
