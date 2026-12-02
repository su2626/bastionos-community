# ADR-0056: Security keys and passkeys as a second factor of the web console

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0022](0022-totp-mfa.md) (TOTP second factor, partial
  session), [ADR-0043](0043-access-relay.md) (access relays)

## Context

P2 lists WebAuthn (EP-IAM-10). Typing a six-digit code at every sign-in to
the console is the most common complaint about TOTP, and a code can be
phished in real time; a security key or a passkey answers a challenge
bound to the console's origin, which a look-alike page cannot replay.

Two constraints shape the design. SSH sign-ins (keyboard-interactive
through the gateway) cannot run a WebAuthn ceremony, so a user signing in
by SSH still needs a code. And WebAuthn binds a credential to a relying
party ID, a host name: the console must be served at a stable name, and an
access relay, served at another name, cannot use the console's keys.

## Decision

- **An addition to the TOTP, not a replacement.** A key is registered only
  by a user whose authenticator app is confirmed, from a complete session,
  with a current code of the app. The TOTP stays the factor of record:
  the second-factor state of a session, the enforcement for
  administrators, recovery codes and SSH sign-ins are unchanged. Removing
  the app (by the user, an installation administrator or the break-glass
  command) removes the keys with it.
- **Sign-in.** A session whose second factor is pending may answer with a
  key instead of a code: `POST /auth/mfa/webauthn/begin` returns the
  options of `navigator.credentials.get` for the user's keys,
  `POST /auth/mfa/webauthn/finish` checks the answer and replaces the
  session exactly as a code does (same transaction, audited with
  `second_factor: webauthn`). A refused answer counts towards the account
  lockout like a wrong code.
- **Challenges.** Kept in PostgreSQL against the browser session that
  began the ceremony (`webauthn_challenges`, one per session, cascade on
  session deletion), valid five minutes, used once: a response is checked
  against it and it is deleted whether the response was good or not. A
  registration challenge is not a sign-in challenge.
- **Credentials.** Stored as the library's credential record in JSON
  (public key, flags, signature counter, transports), without the
  attestation statement; ten keys at most per user; the credential ID is
  unique in the installation. The signature counter is updated in the
  sign-in transaction, conditioned on the record being the one checked: two
  sign-ins racing with the same key cannot both complete. A counter that
  goes back (a possible clone) refuses the sign-in.
- **Parameters.** Library `github.com/go-webauthn/webauthn` (BSD-3-Clause).
  Relying party ID: the host of `BASTION_PUBLIC_URL`; the only accepted
  origin: that URL's scheme, host and port. No public URL, or one with an
  IP address (browsers accept only a domain), turns keys off and logs why.
  Attestation `none` (no vendor list to maintain), resident key
  discouraged (the user is known when the key is asked); user verification
  and the accepted algorithms are the library's defaults.
- **Relays.** The operations are not open through an access relay, and
  `GET /me/mfa` reports `webauthn_available: false` there.
- **Audit.** Adding and removing a key are administrative changes of
  `user_mfa` (`add_key`, `remove_key`, with the key's ID and name).

## Consequences

- A user with a key signs in to the console without typing a code, and a
  phishing page at another origin gets nothing usable.
- A user keeps a working authenticator app: losing every key never locks
  anyone out, and recovery codes and the administrator reset work as
  before.
- Passwordless sign-in (a passkey as the only factor) and requiring a key
  instead of a code for administrators are not part of this decision; they
  can build on the same tables later.
- Testing a stack served at `http://127.0.0.1` needs
  `BASTION_PUBLIC_URL=http://localhost:<port>` and the console opened at
  that address.
