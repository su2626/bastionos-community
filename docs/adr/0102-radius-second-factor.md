# ADR-0102: RADIUS as the second factor

- Status: Accepted (2026-11-25;
  Enterprise Basic confirmed by the product owner the same day)
- Date: 2026-11-25
- Builds on: [ADR-0022](0022-totp-mfa.md) (TOTP and the partial session),
  [ADR-0062](0062-security-key-required-for-administrators.md) (security
  key for administrators), [ADR-0098](0098-community-core-and-enterprise-build.md)
  (editions)

## Context

Many customers already hand out hardware or software tokens (RSA SecurID,
FortiToken, privacyIDEA, Duo or Microsoft NPS acting as a RADIUS server).
They want the bastion to ask for that token's code rather than enrolling an
authenticator app a second time. JumpServer offers RADIUS; we did not.

RADIUS (RFC 2865) is old: PAP hides the code with MD5 of the shared secret,
and in 2024 BlastRADIUS (CVE-2024-3596) showed that an attacker on the path
can forge an Access-Accept unless the answer carries a Message-Authenticator
(RFC 3579).

## Decision

1. **One setting for the installation**, in a single row
   (`radius_settings`, migration 0077): on or off, up to three servers
   (`host` or `host:port`, 1812 by default), the shared secret, the
   NAS-Identifier, a timeout per server (1 to 30 s, 5 by default) and what
   is sent as User-Name: the BastionOS user name or the e-mail address. It
   is changed by holders of `installation:users:write` (read with
   `installation:users:read`) in **Settings → RADIUS**, and audited
   (`bastionos.audit.installation.radius_changed/v1`, which says that the
   secret changed, never the secret).
2. **The shared secret is sealed like the TOTP seeds** (local key, or
   OpenBao Transit with `BASTION_MFA_SEAL=openbao`), with a prefix that
   binds it to this use. It is write-only in the API.
3. **While on, every password sign-in asks for a code** (`mfa_state`
   `verify`), in the console and through the SSH gateway, whether or not
   the user has an authenticator app. The code is checked in this order:
   the app's code or a recovery code first, when the user has them, then
   the RADIUS servers. So an app stays a way back in when the RADIUS
   servers are down, and recovery codes still work. Users of an identity
   provider are not concerned (their provider checked the second factor).
4. **The client** (package `radius`, no dependency): PAP Access-Request
   with User-Name, User-Password, Service-Type Authenticate-Only,
   NAS-Identifier, NAS-IP-Address when known, and a
   **Message-Authenticator first** in the request. An answer is taken only
   when its Response Authenticator **and** its Message-Authenticator
   verify; anything else is ignored as RFC 2865 asks. Servers that do not
   send a Message-Authenticator are therefore not supported (FreeRADIUS
   3.2.5 and later, and NPS since July 2024, send it).
5. **Failover**: each server gets two sends within its timeout; the next
   server is asked only when one does not answer. An Access-Reject is
   final. Access-Challenge (next-token mode, push prompts asking for a
   second round) is not supported and counts as a refusal.
6. **Failures**: a refused code counts like a wrong TOTP code (attempt
   limit, account lockout). Servers that do not answer give
   `503 UNAVAILABLE`, not a wrong code. Sessions completed this way
   have `second_factor = 'radius'`.
7. **Administrators who must use a security key** (ADR-0062): a RADIUS code
   is treated like an app's code: refused in the console when they have a
   key, or leading to `enroll_key` until they register one, which a RADIUS
   code also confirms. While RADIUS is on, a user without an authenticator
   app can hold keys; the session that registers one counts as one that
   showed a key. Panic mode accepts a RADIUS code to confirm an action
   (codes of 6 to 32 characters).
8. **A recovery code is checked before RADIUS is asked**: a typed code of
   a recovery code's length that is not one of the user's unused recovery
   codes goes on to the RADIUS servers, so a 16-character token works.
9. **Edition**: Enterprise Basic (`radius` feature), as in the edition grid
   validated on 2026-11-24. Turning it on is refused with
   `EDITION_REQUIRED` while the license does not open it. **A license that
   ends never lets a password alone in**: once it closes, the settings are
   read-only, RADIUS is still asked at sign-in, and turning it off is the
   only change allowed; users then fall back to their authenticator app,
   or enrol one. TOTP, passkeys and recovery codes stay in every edition
   (engineering rules: MFA is never gated).

## Consequences

- Customers with token appliances use them for the console and SSH.
- No replay check of our own: the RADIUS server keeps track of used codes.
- Not done: Access-Challenge, RADIUS over TLS (RadSec, RFC 6614),
  EAP, a "test" button (an administrator signs in with a test account).

## Tests

- `internal/radius`: accepted and rejected codes, long codes over several
  blocks, Access-Challenge, answers without or with a wrong
  Message-Authenticator or Response Authenticator ignored, a wrong secret,
  a lost request sent again, failover only when a server does not answer;
  storage, validation, sealing, audit without the secret. `internal/api`:
  a closed license only lets RADIUS be turned off.
  `TestAgainstFreeRADIUS` runs against FreeRADIUS 3.2.7 with
  `require_message_authenticator = yes` when `BASTION_TEST_RADIUS` is set.
- `internal/mfa`: the app's code first, RADIUS after, refusals and
  unreachable servers; a 16-character token; a key registered with a
  RADIUS code. `internal/auth`: `verify` asked while RADIUS is on.
- Console: the settings form, read-only without the right.
