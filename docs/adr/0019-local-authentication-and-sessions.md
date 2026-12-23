# ADR-0019: Local authentication and browser sessions

- Status: Accepted
- Date: 2026-11-17
- Deciders: lead architect

## Context

EP-IAM-02 needs local accounts: the installation administrator before any
identity provider is configured, small deployments without a directory,
and the break-glass account that must keep working when OIDC, SAML or
LDAP is down ([IAM-SSO-AD-SYNC](../features/IAM-SSO-AD-SYNC.md)). The
API contract already declares a `sessionCookie` scheme, and
[ADR-0015](0015-frontend-stack.md) requires an HttpOnly, Secure,
SameSite=Strict cookie, a CSRF token for state-changing requests and no
token in JavaScript storage. Threats T1 (credential stuffing) and T2
(XSS/CSRF) of the [threat model](../security/THREAT-MODEL.md) apply.

## Decision

**Password storage.** Argon2id (RFC 9106) from `golang.org/x/crypto/argon2`,
encoded in the PHC string format
(`$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`), with a 16-byte random
salt and a 32-byte output. The parameters are RFC 9106's second
recommended set (64 MiB, 3 passes, 4 lanes). Parameters are read from the
stored string, so they can be raised later; a hash with weaker parameters
than the current ones is replaced at the next successful login. At most 2
hashes run at once per replica (128 MiB), and a login that cannot get a
slot within 5 seconds is answered `503` instead of queueing without bound.

**Password policy** (NIST SP 800-63B §3.1.1.2): 12 to 256 characters,
valid UTF-8, no composition rules, not equal to the username, not in an
embedded list of common passwords. No periodic expiry.

**Credentials table.** Users are global to the installation
([ADR-0004](0004-tenancy-model.md)), so are their password and sessions:
`local_credentials` holds at most one hash per user. Users of identity
providers authenticate there (EP-IAM-04/05/09) and have no row:
BastionOS never stores their passwords.

**Login.** `POST /api/v1/auth/login` with the username and the password.
Every failure, whatever the cause (unknown user, wrong password, locked
account, disabled user, user without a local password), returns the same
`401 INVALID_CREDENTIALS` after the same amount of work: an unknown user
is verified against a dummy hash. The cause goes to the log for the audit
pipeline. The response lists the active organizations the user belongs
to; each later request names the organization it acts in, and
authorization (EP-AUTHZ) checks the membership.

**Lockout.** After 10 consecutive failures an account is locked for 15
minutes (no lockout since 2026-12-10, below); a successful login resets the counter. A per-client-address
limit (20 attempts a minute per replica) slows guessing across accounts.
Amended 2026-11-20: only failed attempts count (an attempt is counted when
it starts and given back when it succeeds), so the users of an office
behind one address are not held back at 9 o'clock while guesses still
are. A refund gives back only what its own window charged: the step
that succeeded, and the earlier steps of its sign-in (a single sign-on's
start and SAML response, a security key's challenge) as far as the
window holds them as pending; a failure is never given back. The limit is set by `BASTION_LOGIN_ATTEMPTS_PER_MINUTE` (Helm
`controlplane.session.loginAttemptsPerMinute`).
The address is the connection's peer, or the right-most untrusted
`X-Forwarded-For` hop when the peer is in `BASTION_TRUSTED_PROXIES`.
Lockout can be used to deny service to a known username; the break-glass
procedure ([§ below](#break-glass)) works around it.
Amended 2026-12-10 (external test, finding B1: ten wrong passwords from
anyone locked a known account for 15 minutes; then, after the full test
of the same day, the lockout was dropped for a slowdown): no account is locked by
failures any more, whether wrong passwords or wrong second-factor codes.
Each failed login of a username waits 0.5 s more than the previous one
(at most 5 s) before it is answered; the count is kept per username and
replica, whether or not the account exists, so the delay says nothing
about it, and ends with a successful login or an hour without failure.
Wrong codes are slowed down the same way, counted per user (C2 of the same
test), so a new session opened with the password does not start their
count again; the right code ends it. Guessing is then bounded by the
per-address limit and the slowdown, not by a lockout: the second factor,
on by default for everyone (ADR-0089), is what keeps a guessed password
from opening a session. `failed_attempts` still counts failures for the
record; `locked_until` is no longer set, and a lock left by an earlier
version is ignored and cleared at the next failure.
Amended 2026-12-21 (pentest of the 3-host installation, finding F1: no
refusal after many wrong passwords; the slowdown alone, per request,
let guesses sent in parallel or from many addresses go on): from the 5th
failed login of a username, whatever the client addresses, its next
attempts are refused with `429` for 1 minute, doubled by each further
failure, at most 15 minutes. A refused attempt is answered at once, checks
no password (not even the right one, so the refusal tells nothing) and
counts nothing, so it cannot lengthen the wait. Like the slowdown, it is
kept per username as typed and per replica, whether or not the account
exists, and is forgotten after a success or an hour without failure.
This is a wait, not a lock: it ends by itself, sign-in by security key or
single sign-on is not held, and no administrator action is needed; a
password set after the last failure (a reset, or the break-glass command)
ends it at once. A
known username can be held this way by someone who keeps failing; the
wait is bounded at 15 minutes for that reason. Set by
`BASTION_LOGIN_BLOCK_AFTER` (0 turns it off) and `BASTION_LOGIN_BLOCK_MAX`
(Helm `controlplane.session.loginBlockAfter`, `loginBlockMax`).
Amended 2026-12-22: from the 15th wrong second-factor code of a user (five
SSH connections of three tries), the next ones are refused with `429` for
10 minutes, and again after each further wrong one until a right code or
an hour without failure. The thresholds are fixed. They are counted per
user whatever the session and the client address, on the console and the
SSH gateway, at sign-in and when a code confirms an action. Codes being
checked at the same moment count as failed until their answer, so sending
many at once gives no more guesses. A right code ends the count. Only
someone who already holds the password can make a user wait; a sign-in
with a security key is not held.

**Sessions.** A login creates a row in `sessions` and sets the cookie
`__Host-bastionos_session` (HttpOnly, Secure, SameSite=Strict, Path=/,
no Domain). The cookie value is 32 random bytes (base64url); the
database stores only their SHA-256, so a database dump yields no usable
session. Sessions end after 30 minutes without a request
(`BASTION_SESSION_IDLE_TIMEOUT`) and 12 hours after login
(`BASTION_SESSION_MAX_LIFETIME`), on logout, when the user is disabled
(re-enabling does not revive them), and when the password changes. The idle
deadline is extended at most once a minute (a quarter of the idle
timeout when that is shorter), to bound writes. A login locks the user
row while creating its session, so a concurrent disable either revokes
the new session or makes the login fail.

**CSRF.** Each session has a random CSRF token, returned by the login and
by `GET /api/v1/auth/session`, and stored with the session (it is not a
credential on its own). Requests authenticated by the cookie with a
method other than GET, HEAD or OPTIONS must send it in `X-CSRF-Token`;
otherwise `403 CSRF_FAILED`. This adds to SameSite=Strict, which older or
misconfigured clients may not honour.

**Break-glass.** `controlplane admin set-password --username <name>
[--org <slug>] [--password-file <file>]` (the password is read from the
file or standard input, never from the command line) runs with database
access only, on the server: it creates the user if needed, makes it a
member of the organization (default `system`), re-enables it, sets the
password, unlocks the account and revokes its sessions.
It is how the first administrator is created and how a locked-out
installation is recovered. Strong MFA on this account comes with
EP-IAM-03.

## Alternatives considered

- **bcrypt**: limited to 72 bytes of input and not memory-hard.
- **scrypt**: acceptable, but Argon2id is the current recommendation of
  RFC 9106 and OWASP.
- **Signed stateless tokens (JWT) in the cookie**: cannot be revoked
  before expiry without a server-side list, which is the session table
  again.
- **Sessions in Valkey**: faster, but Valkey is a cache
  ([ADR-0009](0009-cache-valkey.md)) and losing it must not log everyone
  out or, worse, lose revocations. PostgreSQL is already the source of
  truth; caching can come later.
- **Double-submit CSRF cookie**: needs a signing key to bind it to the
  session; the session-bound token needs none.

## Consequences

- Positive: no password or usable token at rest; revocation is immediate;
  no new infrastructure.
- Negative: each authenticated request reads PostgreSQL; logins cost 64
  MiB and about 100 ms of CPU, which is the point but bounds throughput;
  the address limit is per replica until it moves to Valkey.
- Follow-up: TOTP MFA (EP-IAM-03), API tokens for automation (EP-IAM-07),
  audit events for logins once the audit pipeline exists, admin RBAC
  (EP-AUTHZ-01) before the identity endpoints are opened.
