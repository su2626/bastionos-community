# Local authentication and browser sessions

Status: **implemented** (EP-IAM-02). Decision: [ADR-0019](../adr/0019-local-authentication-and-sessions.md).
Data model: [DATABASE-SCHEMA](DATABASE-SCHEMA.md) §5.

## 1. Scope

Local passwords for the installation administrator, for deployments
without a directory, and for the break-glass account. Users of identity
providers (OIDC, SAML, LDAP: EP-IAM-04/05/09) never have a local
password. The second factor (TOTP, EP-IAM-03) is described in
[MFA](MFA.md); API tokens for automation in [API-TOKENS](API-TOKENS.md)
(ADR-0141).

## 2. API

| Operation | Auth | Result |
|---|---|---|
| `POST /api/v1/auth/login` `{username, password}` | public | `200` + `Set-Cookie: __Host-bastionos_session=…; Path=/; HttpOnly; Secure; SameSite=Strict` + session info (user, organizations, `csrf_token`, expiry, `mfa_state`). When `mfa_state` is not `complete`, the session is partial until the second factor is given ([MFA](MFA.md)) Failures: `401 INVALID_CREDENTIALS` (always the same), `429 RATE_LIMITED`, `503 UNAVAILABLE` |
| `GET /api/v1/auth/session` | session | Same session info, so a reloaded page recovers the CSRF token |
| `POST /api/v1/auth/logout` | session + CSRF | `204`, session revoked, cookie expired |
| `PUT /api/v1/orgs/{orgId}/members/{userId}/password` `{password}` | `members:write` or `installation:users:write` | `204`: an administrator sets a member's initial password or resets it; the policy applies (`400 PASSWORD_REJECTED` with the rule), the account is unlocked and all of its sessions end. A user who also belongs to another organization, even a disabled one, is changed only with `installation:users:write` (`403`), so an organization administrator never takes over an account shared with other organizations. Audited as `user set_password` |

Every operation whose contract has a non-empty `security` needs a valid
session (`401 UNAUTHENTICATED` otherwise), checked **before** request
validation, so anonymous callers learn nothing about the API. A request
with a method other than GET, HEAD or OPTIONS must also carry the
session's token in `X-CSRF-Token` (`403 CSRF_FAILED`).

## 3. Rules

| Rule | Value |
|---|---|
| Hash | Argon2id, 64 MiB, 3 passes, 4 lanes, 16-byte salt, PHC string; upgraded at login when the parameters are raised |
| Concurrency | 2 hashes at once per replica; a login waiting more than 5 s gets `503` |
| Password policy | 12 to 256 characters, no control characters, not the username, not a common password; no composition rule, no expiry |
| Lockout | None: no number of failures locks an account. Each failure slows the next refusal by 0.5 s more (at most 5 s): per username for passwords, whether or not the account exists; per user for second-factor codes, across sessions; forgotten after a success or an hour without failure. From the 5th failed login of a username, from any address, its next attempts get `429` (the time left in `Retry-After`, in seconds, and in the detail) for 1 minute, doubled by each further failure, at most 15 minutes (`BASTION_LOGIN_BLOCK_AFTER`, 0 turns it off; `BASTION_LOGIN_BLOCK_MAX`); the wait ends by itself and does not hold sign-in by security key or single sign-on. From the 15th wrong second-factor code of a user, from any session or address, their next codes get `429` for 10 minutes (not configurable) |
| Rate limit | 20 failed sign-in attempts a minute per client address and replica (`BASTION_LOGIN_ATTEMPTS_PER_MINUTE`); an IPv6 client is counted by its /64, the audit keeps the full address; a successful sign-in, second factor or single sign-on is not counted |
| Session | 32 random bytes in the cookie, SHA-256 in the database; idle 30 min (`BASTION_SESSION_IDLE_TIMEOUT`), absolute 12 h (`BASTION_SESSION_MAX_LIFETIME`) |
| Revocation | Logout; password change (all sessions); disabling the user (all sessions, not revived by re-enabling). A password change and disabling the user also revoke the user's database connection tokens and delete their unredeemed terminal tickets, in every organization |
| Client address | Peer address, or the right-most `X-Forwarded-For` hop not in `BASTION_TRUSTED_PROXIES` (Helm `controlplane.trustedProxies`): CIDRs, addresses or host names. Compose trusts only the stack's own services by name (`web`, `tls`, `relay-entry`); a reverse proxy of the operator is added in `.env`, e.g. `BASTION_TRUSTED_PROXIES=192.0.2.10` |

Browsers keep `Secure` cookies only over HTTPS or on `localhost`: the
Compose stack, bound to `127.0.0.1` by default, works as is; any other
exposure needs TLS in front.

## 4. Break-glass and first administrator

```sh
# On the server, with the control plane's database configuration:
printf '%s\n' "$PASSWORD" | controlplane admin set-password --username admin
controlplane admin set-password --username admin --password-file /run/secrets/admin_password
```

The command creates the user if needed, makes it a member of the
organization given by `--org` (default `system`), re-enables it, sets the
password (policy enforced), unlocks it, revokes its sessions and binds
`org_admin` in that organization ([ADR-0020](../adr/0020-administrative-rbac.md)):
in the system organization, an installation administrator. When that
administrator has lost their authenticator app, `controlplane admin
reset-mfa --username admin` removes it ([MFA](MFA.md) §5). It needs
no running API and no identity provider. It logs a `break-glass password
set` warning; restrict who can run it to the operators of the database.

## 5. Threats

| Threat | Mitigation |
|---|---|
| Credential stuffing, guessing (T1) | Slowdown per username, address rate limit, second factor, common-password list, Argon2id cost |
| Account enumeration | Identical `401` and identical work for every failure |
| Organization administrator taking over a shared account | Setting a password of a user who belongs to another organization (disabled ones included, migration 0021) needs `installation:users:write` |
| Database theft | No password, only Argon2id hashes; no session token, only SHA-256 |
| XSS stealing the session (T2) | HttpOnly cookie, no token in JavaScript storage |
| CSRF (T2) | SameSite=Strict and a session-bound CSRF token |
| Cookie injection from a sibling subdomain | `__Host-` prefix: host-only, Secure, Path=/ |
| Memory exhaustion through logins | Bounded hashing concurrency, bounded wait, 1 MiB body cap |
| Spoofed client address | `X-Forwarded-For` honoured only from trusted proxies; no private range is trusted by default |
| Lockout used for denial of service | No lockout; the slowdown delays an answer by 5 s at most |

## 6. Acceptance criteria and tests

| Criterion | Test |
|---|---|
| Hash format, parameters, upgrade, malformed hashes never match | `auth.TestProductionParameters`, `TestHashAndVerify`, `TestRehashOnLogin` |
| Policy | `auth.TestPolicy`, `TestSetPasswordPolicy` |
| Login, session lookup, logout; token not stored | `auth.TestLoginAndSession` |
| Failures indistinguishable | `auth.TestLoginFailuresLookAlike`, `api.TestLoginErrors` |
| No lockout, slowdown | `auth.TestNoLockout`, `auth.TestSlowdown`, `auth.TestSecondFactorSlowdown`, `auth.TestDirectoryUserSecondFactorNoLockout` |
| Rate limit | `auth.TestRateLimit`, `TestLimiter`, `TestLimiterKey` |
| Idle and absolute expiry | `auth.TestSessionLifetime` |
| Revocation on password change and disable, including a disable racing a login | `auth.TestRevocation`, `TestLoginRacingDisable` |
| Activity keeps a session with the minimum idle timeout alive | `auth.TestMinimumIdleTimeout` |
| Cookie attributes, CSRF, authentication before validation | `api.TestLoginSessionLogout`, `TestProtectedOperationsNeedASession` |
| Trusted proxies | `api.TestClientAddress` |
| Break-glass command | `service.TestAdminSetPassword` |
