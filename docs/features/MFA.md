# Second factor (TOTP)

Status: **implemented** (EP-IAM-03). Decision: [ADR-0022](../adr/0022-totp-mfa.md).
Builds on [LOCAL-AUTHENTICATION](LOCAL-AUTHENTICATION.md). Data model:
[DATABASE-SCHEMA](DATABASE-SCHEMA.md) §5.

## 1. Scope

Time-based codes of an authenticator app (RFC 6238) as the second factor
of local sign-in, with single-use recovery codes. Administrators must use
it by default. It is part of the Community core: no licence gates it.
Security keys and passkeys (WebAuthn) can replace the code at sign-in to
the console, in addition to the app (§7, [ADR-0056](../adr/0056-security-keys-and-passkeys.md)).

## 2. Sign-in

1. `POST /auth/login` checks the password. The session info carries
   `mfa_state`:
   - `complete`: nothing more to do;
   - `verify`: the user has an app and must give a code;
   - `enroll`: the user holds an administrative role and has no app yet.
   After the code, a session may also be in `enroll_key`
   ([ADR-0062](../adr/0062-security-key-required-for-administrators.md)):
   the user must use a security key and this session has not shown one. It is a full
   session that reaches only the operations below and the registration
   of a key (`POST /me/mfa/webauthn` and `/finish`), until the key is
   registered; everything else answers `403 SECURITY_KEY_REQUIRED`.
2. Until `mfa_state` is `complete`, the session is **partial**: it lasts
   10 minutes, and every operation answers `403 MFA_REQUIRED` except those
   marked `x-bastionos-mfa-step` in the contract: `GET /auth/session`,
   `POST /auth/logout`, `POST /auth/mfa/verify`, `GET /me/mfa`,
   `POST /me/mfa/totp`, `POST /me/mfa/totp/confirm` and the two security
   key steps `POST /auth/mfa/webauthn/begin` and `/finish`.
3. `POST /auth/mfa/verify {code}` (6 digits, or a recovery code) or, for
   `enroll`, `POST /me/mfa/totp/confirm {code}` revokes the partial
   session and opens a new one: new cookie, new CSRF token, `mfa_at` set.

The state is computed again on every request of a session opened without
a second factor: a role granted meanwhile makes the next request answer
`403 MFA_REQUIRED`, and the console sends the user to the second step.

## 3. API

| Operation | Who | Result |
|---|---|---|
| `POST /auth/mfa/verify {code}` | session in `verify` | `200` new session. `401 INVALID_CODE` (counted: see below), `409 MFA_NOT_PENDING`, `429 RATE_LIMITED`, `503 UNAVAILABLE` (OpenBao) |
| `GET /me/mfa` | any session | `{totp, confirmed_at, recovery_codes_left, required, security_keys, webauthn_available}` |
| `POST /me/mfa/totp` | session without a confirmed app | `201 {secret, otpauth_uri, qr_png}`, shown once; replaces an unconfirmed enrolment. `409 MFA_ALREADY_ENROLLED` |
| `POST /me/mfa/totp/confirm {code}` | same | `200 {recovery_codes, session}`: the app is confirmed, ten recovery codes are shown once and the session is replaced. `401 INVALID_CODE`, `409 MFA_NOT_ENROLLING` |
| `POST /me/mfa/recovery-codes {code}` | full session | `200 {recovery_codes}`: new codes replace the old ones |
| `POST /me/mfa/totp/disable {code}` | full session | `204`. `409 MFA_REQUIRED` for an administrator while enforcement is on |
| `DELETE /users/{id}/mfa` | `installation:users:write` | `204`: app and codes removed, the user's sessions revoked. `404` when there is nothing to reset |

A wrong code given to `verify`, `recovery-codes` or `disable` counts
for the user: from the 15th on, their next codes are refused for 10
minutes (ADR-0019). A wrong first code
while confirming does not (the user is still setting the app up); the
per-address attempt limit applies to all of them.

## 4. Rules

| Rule | Value |
|---|---|
| Codes | HMAC-SHA-1, 6 digits, 30-second steps, current step ±1, compared in constant time (`github.com/pquerna/otp`) |
| Replay | The last accepted step is stored; a code of that step or an earlier one is refused. Two requests racing with the same code: one wins |
| Seed | 160 random bits with the user ID in the plaintext, sealed before it reaches PostgreSQL. `BASTION_MFA_SEAL=local` (default): AES-256-GCM under the key of `BASTION_MFA_SEED_KEY_FILE` (64 hexadecimal characters, `openssl rand -hex 32`). `openbao`: Transit key `mfa-seeds`. Each seed opens with the sealer its prefix names (`local:` or `vault:`), so a switch needs no new enrolment while both are configured |
| Recovery codes | 10 codes of 120 random bits (`xxxx-xxxx-xxxx-xxxx-xxxx-xxxx`), single use, stored as SHA-256; spaces, dashes and case ignored. Codes issued by earlier versions (80 bits, `xxxx-xxxx-xxxx-xxxx`) stay valid until used or regenerated |
| Enforcement | `BASTION_MFA_REQUIRE_USERS` (default `true`, [ADR-0089](../adr/0089-second-factor-for-every-user.md)): every user must enrol. Users who sign in through an identity provider set to `mfa: provider` are not asked again: the provider's sign-in stands for it. `BASTION_MFA_REQUIRE_ADMINS` (default `true`): with `BASTION_MFA_REQUIRE_USERS=false`, only a user with any role binding, direct or through a group, in any organization, must enrol. The control plane refuses to start without its sealer while either is on |
| Security key required | `BASTION_MFA_REQUIRE_ADMIN_KEYS` (default `false`, [ADR-0062](../adr/0062-security-key-required-for-administrators.md)): the same users must sign in to the console with a security key or a passkey. A code of the app opens a session that can only register a key (`mfa_state: enroll_key`), and registering it completes that session only; once they have a key, a code of the app is refused at sign-in (`403 SECURITY_KEY_REQUIRED`), a recovery code is not; the last key cannot be removed. Not asked of SSH sign-ins, nor of sessions whose second factor the identity provider checked. Through an external access portal, such a user cannot sign in. Needs `BASTION_MFA_REQUIRE_ADMINS` and `BASTION_PUBLIC_URL` with a host name: the control plane refuses to start otherwise |
| Warning | An administrator without an app (enforcement off) gets `admin_without_mfa: true` in the session; the console shows a banner on every page |
| Without OpenBao | Nothing changes with the local key. With `openbao`, codes of the app answer `503`; recovery codes still work |

## 5. Break-glass

```sh
controlplane admin reset-mfa --username admin
```

Removes the user's app and recovery codes and revokes their sessions. It
needs only the database (OpenBao may be what is down). Audited as
`user_mfa reset` by the command. With `admin set-password`, it is the way
back in when every administrator lost their app.

### Before an OpenBao is replaced or emptied

Seeds sealed by OpenBao Transit (`vault:` ciphertexts: enrolled with
`BASTION_MFA_SEAL=openbao`, or before the local key existed) open only
with that OpenBao's `mfa-seeds` key. If the OpenBao is replaced by an
empty one, those second factors are lost. **While the old OpenBao still
answers**, seal them again with the local key:

```sh
controlplane admin reseal-mfa
```

- It needs the database, `BASTION_MFA_SEED_KEY_FILE` and the OpenBao that
  sealed the seeds (the control plane's `BASTION_OPENBAO_*` settings).
- It prints how many seeds were resealed, and the users whose seed
  OpenBao no longer opens (exit code 3 when there are any). Each change
  is audited (`mfa reseal`).
- It can be run again: seeds already sealed by the local key are left
  alone.

Once the key is gone, nothing opens those seeds. At sign-in, the user
gets `409 MFA_SEED_UNREADABLE`, and the console says so: it is neither a
wrong code nor an outage, and it does not count towards the lockout. A
recovery code still signs the user in; otherwise an administrator resets
the second factor (console, or `admin reset-mfa`) and the user sets it up
again.

## 6. Console

- The sign-in page asks for the code after the password, or walks an
  administrator through the set-up (QR code, key in groups of four, first
  code), then shows the recovery codes with a `.txt` download before going
  on.
- A red banner under the status bar warns an administrator without an
  app, with a link to **Settings → security**.
- **Settings → security** shows the app, the recovery codes left, and lets
  the user generate new codes or remove the app (not offered when it is
  required).

## 7. Threats

| Threat | Mitigation |
|---|---|
| Stolen password (T1) | Partial session reaches nothing but the second step |
| Guessing codes | From the 15th wrong code of a user, from any session or address, the next ones get `429` for 10 minutes, and again after each further wrong one until a right code or an hour without failure; codes sent at once count together, so parallel guesses gain nothing; address rate limit, 10-minute partial session |
| Replayed code (shoulder surfing, phishing relay after use) | Last accepted step stored per user |
| Database theft | Seeds sealed by a key kept outside the database (local key file or Transit); recovery codes hashed |
| Lost seed key | Back it up with the database's backups, apart from them; otherwise reset every second factor |
| Seed ciphertext copied to another user's row | Plaintext names the user; mismatch refused |
| Session fixation across the second factor | New session (cookie and CSRF token) on completion |
| Stolen full session removing the factor | Needs a current code; refused to administrators |
| Lost phone | Recovery codes; installation administrator reset; break-glass command |

## 8. Acceptance criteria and tests

| Criterion | Test |
|---|---|
| Enrolment, restart, sealed seed, confirmation, recovery codes | `mfa.TestEnrolment` |
| Local key end to end against PostgreSQL (migration 0019), Transit seeds still verify after the switch | `mfa.TestLocalSealerEnrolment` |
| Skew, replay, racing commits, recovery codes single use, regeneration | `mfa.TestCodes` |
| A copied ciphertext does not open as another user's seed | `mfa.TestSealedSeedBelongsToItsUser` |
| OpenBao down: `UNAVAILABLE`, recovery codes still work | `mfa.TestOpenBaoUnavailable` |
| Disable needs a code; reset revokes sessions; audit trail | `mfa.TestDisableAndReset` |
| Partial sessions reach only their steps | `api.TestProtectedOperationsNeedASession` |
| Administrator enrols at sign-in, session rotated, replay refused, recovery code once, lockout ends the session | `service.TestAdministratorsEnrolAndSignInWithTOTP` |
| Self-service, role granted mid-session, reset by an installation administrator | `service.TestUsersManageTheirOwnTOTP` |
| Break-glass reset | `service.TestBreakGlassResetMFA` |
| Local sealer: round trip, fresh nonce, other key, altered or truncated ciphertext refused; key format; seeds opened by their prefix | `mfa.TestLocalSealer`, `mfa.TestParseLocalKey`, `mfa.TestSealersOpenByPrefix` |
| Start-up refused without the key while enforced; inline key, bad key, unknown sealer refused | `service.TestMFASealer` |
| `admin_without_mfa` for an administrator without an app, not for a member or once enrolled | `service.TestAdminWithoutMFAFlag` |
| Console flows, warning banner | `web/src/pages/MFA.test.tsx` |

## 7. Security keys and passkeys (WebAuthn)

[ADR-0056](../adr/0056-security-keys-and-passkeys.md). A user whose app is
confirmed can add up to ten security keys or passkeys in the console
(Settings, security), and then answer the second step of a console
sign-in with one instead of a code. SSH sign-ins still ask for the code.
Removing the app removes the keys.

| Operation | Who | Result |
|---|---|---|
| `GET /me/mfa/webauthn` | full session | `{items: [{id, name, created_at, last_used_at}]}` |
| `POST /me/mfa/webauthn {code}` | full session, app confirmed | `200 {options}` for `navigator.credentials.create`. `401 INVALID_CODE` (counts towards the lockout), `409 MFA_NOT_ENROLLED`, `409 TOO_MANY_KEYS`, `503 WEBAUTHN_OFF` |
| `POST /me/mfa/webauthn/finish {name, credential}` | same session | `201` the key. `400 KEY_REFUSED` (the request is used up), `400 INVALID_NAME`, `409 NO_CEREMONY`, `409 SECURITY_KEY_EXISTS` |
| `DELETE /me/mfa/webauthn/{id}` | full session | `204`, `404` |
| `POST /auth/mfa/webauthn/begin` | session in `verify` | `200 {options}` for `navigator.credentials.get`. `409 NO_SECURITY_KEY`, `409 MFA_NOT_PENDING`, `503 WEBAUTHN_OFF` |
| `POST /auth/mfa/webauthn/finish {credential}` | same session | `200` new session, as `POST /auth/mfa/verify`. `401 INVALID_CODE` (counts towards the lockout; the request is used up), `409 NO_CEREMONY` |

| Rule | Value |
|---|---|
| Relying party | ID: the host of `BASTION_PUBLIC_URL`; origin: its scheme, host and port. Without a public URL, or with an IP address, keys are off (`webauthn_available: false`) |
| Challenge | One per browser session, five minutes, used once whatever the answer |
| Key record | Public key, flags and signature counter (JSON), no attestation statement; a counter that goes back refuses the sign-in (possible clone) |
| Relays | Not available through an external access portal |
| Audit | `user_mfa` changes `add_key` and `remove_key`; the sign-in records `second_factor: webauthn` |


## 8. RADIUS (Enterprise Basic)

An installation can ask every user who signs in with a password for the
code of a token checked by RADIUS servers (RSA SecurID, FortiToken,
privacyIDEA, NPS), in the console and through the SSH gateway: see
[ADR-0102](../adr/0102-radius-second-factor.md). Set in **Settings →
RADIUS** by holders of `installation:users:write`: up to three servers,
the shared secret (sealed like the seeds, never read back), the
NAS-Identifier, the timeout per server and the User-Name sent (user name
or e-mail address).

- The app's code and the recovery codes are tried first and stay valid,
  so they remain a way back in when the servers are down.
- Answers must carry a valid Message-Authenticator (BlastRADIUS,
  CVE-2024-3596); FreeRADIUS 3.2.5+ and NPS since July 2024 send it. Set
  `require_message_authenticator = yes` for BastionOS on the server.
- The next server is asked only when one does not answer; a rejection is
  final. Access-Challenge is not supported.
- Unreachable servers answer `503 UNAVAILABLE`; a refused code counts
  like a wrong code. Sessions show `second_factor = radius`.
- While the license does not open it, the settings are read-only and
  RADIUS is still asked: a license that ends never lets a password alone
  in. Turning it off is the only change allowed; users then sign in with
  their app, or enrol one.
