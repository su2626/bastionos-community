# ADR-0022: TOTP second factor, enforced for administrators

- Status: Accepted
- Date: 2026-11-17 (amended 2026-11-18: seeds sealed by a local key, no OpenBao dependency)
- Deciders: lead architect

## Context

The threat model (T1) asks for MFA for administrators by default, and
ADR-0019 leaves the second factor of local sign-in to EP-IAM-03. The charter
puts MFA in the Community core, never behind a licence. WebAuthn will come
later. An authenticator app with time-based codes works everywhere today,
including offline consoles.

## Decision

- **Algorithm.** TOTP (RFC 6238): HMAC-SHA-1, 6 digits, 30-second steps.
  Every authenticator app supports these parameters. A code is accepted
  for the current step and one step either side. Codes are computed by
  `github.com/pquerna/otp` (Apache-2.0); BastionOS only compares them, in
  constant time.
- **Replay.** The last accepted step is stored per user. A code for that
  step or an earlier one is refused, so an observed code cannot be used
  twice.
- **Seed at rest** (amended 2026-11-18). The 160-bit seed is encrypted
  before it reaches PostgreSQL, by one of two sealers chosen with
  `BASTION_MFA_SEAL`:
  - `local` (default): AES-256-GCM from Go's standard library, under a
    256-bit key the operator provides in a file
    (`BASTION_MFA_SEED_KEY_FILE`, 64 hexadecimal characters, a Compose
    secret or a Kubernetes Secret). Random 96-bit nonce per seed,
    associated data `bastionos/mfa-seed/v1`, ciphertext stored as
    `local:v1:` and base64(nonce ‖ ciphertext);
  - `openbao`: the Transit key `mfa-seeds` (aes256-gcm96), as first
    decided.

  Each stored seed is opened by the sealer its prefix names, so seeds
  sealed by Transit keep working after a switch to the local key while
  OpenBao is configured. The plaintext names the user, so a ciphertext
  copied to another user's row does not decrypt as theirs. The database
  alone reveals no seed.
- **Recovery codes.** Ten single-use codes of 80 random bits are shown once,
  at confirmation. Only their SHA-256 is stored: high-entropy codes need no
  slow hash.
- **Sign-in in two steps.** A password accepted for a user with a confirmed
  TOTP opens a *partial* session that lasts 10 minutes. A partial session
  may only read itself, log out and complete the second factor. Completing
  it revokes the partial session and opens a new one, with a new cookie and
  CSRF token. A wrong code counts towards the same lockout as a wrong
  password and is audited. So does a wrong code given to regenerate
  recovery codes or remove the app, so that a stolen session cannot guess
  its way to removing the factor; a wrong first code while setting the app
  up does not. The operations open to a partial session are marked
  `x-bastionos-mfa-step` in the API contract; every other one answers
  `403 MFA_REQUIRED`.
- **Enrolling during a full session.** Confirming an app always replaces
  the session by one whose second factor is checked: a session opened with
  a password alone would otherwise turn partial as soon as the user has an
  app.
- **Administrators must enrol.** A user who holds any administrative role
  binding (directly or through a group, in any organization) and has no
  confirmed TOTP gets a partial session that can only enrol. This is on by
  default (`BASTION_MFA_REQUIRE_ADMINS=true`). The check is made on every
  request of a session without a verified second factor, so a role granted
  during a session takes effect at once. The cost of the check falls only
  on such sessions.
- **Self-service and reset.**
  - Users enrol, regenerate recovery codes or remove their TOTP themselves.
    Removing it needs a current code. An administrator cannot remove it
    while enforcement is on.
  - An installation administrator (`installation:users:write`) can reset
    another user's MFA. A reset revokes that user's sessions.
  - Break-glass: `controlplane admin reset-mfa --username` needs only the
    database.
- **No OpenBao dependency** (amended 2026-11-18, product owner's
  decision). Second factors are a core function and work without OpenBao.
  With the local key, verifying a code needs nothing but the control
  plane and its database. With `openbao`, an unreachable OpenBao makes
  completing the second factor answer `503`; recovery codes still work.
  While administrators must enrol, a control plane without its sealer
  (no key file with `local`, no OpenBao with `openbao`) refuses to start,
  rather than leave administrators without a second factor. When
  enrolment is not required and no key is set, nobody can enrol and a
  warning is logged.
- **Warning banner** (added 2026-11-18). An administrator without a
  confirmed app (possible only when `BASTION_MFA_REQUIRE_ADMINS=false` or
  no sealer is configured) gets `admin_without_mfa` in the session, and the
  console shows a warning banner on every page linking to the set-up. The
  banner complements the obligation, it does not replace it.
- **Single sign-on** (planned with OIDC, EP-IAM). A user signing in through
  an identity provider (Keycloak or another) proves the second factor
  there; BastionOS will rely on the provider's claims instead of asking for
  its own code.

## Alternatives set aside

- **Seed encrypted by a key in the control plane's configuration**: first
  set aside as one more long-lived secret to distribute, which is the job
  ADR-0007 gives OpenBao. Adopted on 2026-11-18 as the default: the product
  owner wants second factors not to depend on OpenBao. The key is provided
  as a file (never inline in the environment) and must be backed up;
  Transit remains available with `BASTION_MFA_SEAL=openbao`.
- **Seed stored in plain text**: a copy of the database would give every
  account's codes.
- **Seed in OpenBao KV**: same dependency as Transit, but the seed would be
  readable by whoever reads the KV mount; Transit never returns its key.
- **SMS or e-mail codes**: weak (SIM swap, mailbox compromise) and need an
  outbound channel; rejected for administrators.
- **Upgrading the partial session in place**: keeps a token issued before
  the second factor alive; rotation closes that fixation path.

## Consequences

- The local key is one more secret to back up: losing it means resetting
  every second factor (`controlplane admin reset-mfa`) and enrolling again.
  Rotating it is a later item (seeds would be re-sealed in place).
- The control plane's OpenBao policy gains `keys`, `encrypt` and `decrypt`
  on `<transit>/…/mfa-seeds`, used with `BASTION_MFA_SEAL=openbao` and to
  open seeds sealed before the switch. Customer-managed OpenBao teams apply the
  regenerated policy, and the preflight check reports what is missing.
- Access policies can later require a recent second factor (`mfa_at` is kept
  on the session).
- WebAuthn (passkeys) is a later item. It will reuse the partial session and
  the enrolment rules.
