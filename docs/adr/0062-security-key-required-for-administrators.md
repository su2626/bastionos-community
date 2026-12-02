# ADR-0062: A security key required of administrators, as a setting

- Status: Accepted (decision of the product owner, 2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0022](0022-totp-mfa.md) (TOTP second factor, partial
  session), [ADR-0056](0056-security-keys-and-passkeys.md) (security keys
  and passkeys), [ADR-0043](0043-access-relay.md) (access relays)

## Context

ADR-0056 added security keys and passkeys to the console's second factor,
next to the authenticator app, and left open whether administrators could
be made to use them. A code of the app can be phished in real time; a key
answers only for the console's own address. The product owner chose a
setting, off by default, and passwordless sign-in for later.

A key is registered from a session and with a code of the app, cannot be
used from an SSH client, nor through an access relay (whose address is not
the console's), and an identity provider may check the second factor in
BastionOS's place (ADR-0031, ADR-0058).

## Decision

- **A setting of the installation**: `BASTION_MFA_REQUIRE_ADMIN_KEYS`
  (Helm `controlplane.mfa.requireAdminKeys`), `false` by default. It
  concerns the users `BASTION_MFA_REQUIRE_ADMINS` concerns (any role
  binding, direct or through a group), needs that setting, and needs
  `BASTION_PUBLIC_URL` with a host name: the control plane refuses to
  start otherwise, rather than run with a requirement nobody can meet.
- **Sessions remember their second factor**: `sessions.second_factor`
  (migration 0052) is `totp`, `recovery_code`, `webauthn`, `provider`
  (checked by the identity provider) or `terminal` (a code typed in an
  SSH client through the gateway).
- **A first key.** A console session of such a user completed with a code
  of the app is in a new state, `enroll_key`: it
  reaches the operations of a pending second factor and the registration
  of a key (`x-bastionos-key-step`), nothing else
  (`403 SECURITY_KEY_REQUIRED`), also during a freeze of the installation.
  Registering a key makes that session complete (it is marked
  `webauthn`: it has shown a key), and only that one: another session of
  the user opened with a code, perhaps not theirs, has shown nothing and
  stays where it was. The state is computed
  at each request, like the others: a role granted during a session
  applies at once.
- **Then the key.** Once they have a key, a code of the app is refused at
  the console's sign-in (`403 SECURITY_KEY_REQUIRED`), without being used
  up. Their last key cannot be removed (`409`; counted under the user's
  row lock, so that two removals at once do not take the last two).
- **A recovery code stays the way back in** for someone who lost their
  keys, as do the administrator reset and the break-glass command
  (ADR-0022), which remove app and keys together.
- **Not concerned**: SSH sign-ins, where no key can answer (the code of
  the app, as before), and sessions whose second factor the identity
  provider checked (its policy applies).
- **Access relays**: such a user cannot complete a sign-in through a
  relay, with any code. Administration is done from inside.

## Alternatives considered

- **Refusing the code of the app outright**: a new administrator could
  never register a first key, which takes a session.
- **Letting a session opened with a code work while the key is missing**,
  with a banner: the requirement would be advice.
- **A setting per organization**: users are global and a session is not
  tied to one organization (ADR-0004); the second factor is decided for
  the installation, as `BASTION_MFA_REQUIRE_ADMINS` is.
- **Refusing recovery codes too**: losing a key would need another
  administrator or the break-glass command every time. Recovery codes are
  single use, long, and shown once.

## Consequences

- With the setting on, the first sign-in of each administrator registers
  a key. An administrator's session opened with a code before the
  setting was turned on has to sign in again with a key, or register
  one. Sessions opened before migration 0052 have no recorded factor
  and are left alone; they end within the session lifetime, 12 hours by
  default.
- A phished password and code of the app give an attacker nothing in the
  console once the administrator has a key. Until then they could
  register their own: an administrator should register their key as soon
  as the setting is on, and the registration is audited (`add_key`).
  A recovery code remains a typed secret.
- SSH sign-ins of administrators are as strong as before, not stronger.
- Each request of a session completed with a code costs one more query
  while the setting is on (is the user an administrator?).
- Passwordless sign-in is still not part of this.
