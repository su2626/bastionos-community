# ADR-0030: Directory users log in by binding to their directory, found again by immutable identifier

- Status: Accepted (2026-11-18)
- Date: 2026-11-18
- Builds on: [ADR-0029](0029-directory-sync.md)

## Context

ADR-0029 brings LDAP and Active Directory users into an organization, but
they had no way to log in. The specification
(docs/features/IAM-SSO-AD-SYNC.md) asks for bind authentication over TLS,
with no plaintext bind, and for directory-disabled accounts to lose access.

## Decision

- **A user a directory owns proves their password to that directory,
  never to a local hash.** The login endpoint, the gateways' login and
  every other password login go through `auth.Login`. That function asks the
  directory first (`auth.Service.External`, implemented by
  `directory.Store.Verify`). A user no directory owns logs in with their
  local password, as before. A local password that a directory user may
  still have opens nothing.
- **Found again, then bound.** The control plane binds with the
  directory's bind account. It searches the user scope (base DN and user
  filter) for the identifier the user was linked by (`entryUUID`; the
  `objectGUID` bytes; a hexadecimal identifier as bytes or text). It checks
  that the entry is enabled (`userAccountControl`, `nsAccountLock`), then
  binds as that entry with the password given.
  - A user moved or renamed in the directory still logs in before the
    next run.
  - A user removed, out of scope or disabled there is refused at once,
    without waiting for the run that will disable them.
- **Refusals.** An empty password is refused before any bind, because it
  would be an unauthenticated bind. So is a disabled directory, and a
  directory that cannot be reached or trusted: login fails closed. The
  client always gets "invalid credentials". The audit event
  `auth.login.failed` carries `method: ldap` and the reason:
  - `wrong_password`
  - `not_in_directory`
  - `ambiguous_entry`
  - `disabled_in_directory`
  - `directory_disabled`
  - `directory_unavailable`
  - `empty_password`
- **No local lockout for directory users.** The directory applies its own
  lockout policy. The per-address attempt limit of the login still applies.
  No hash of a directory password is ever kept. Wrong second-factor codes
  are checked here, so they still count: a user with no local credential
  has their counter and `locked_until` in `external_lockouts`. A locked
  user is refused before the directory is asked (reason `account locked`).
  Amended 2026-12-10: wrong codes no longer lock anyone (ADR-0019); they
  are counted in `external_lockouts` and slowed down, and the directory is
  always asked.
- **Finding the link at login.** Nothing scopes the transaction to an
  organization at login. A function, `bastionos_user_directory`, reads the
  one link of the user named, under a SELECT-only policy, like
  `bastionos_user_organizations`.
- **The second factor is unchanged.** A directory user with a TOTP gives
  it, and an administrator without one must enrol (ADR-0022).

## Consequences

- Every login of a directory user costs a connection to the directory
  (TLS, two binds and one search, bounded to 15 seconds; the bound covers
  the connection, StartTLS and the service bind too, so a server that
  accepts and then stalls cannot hold a login). That is the
  price of refusing at once someone the directory no longer accepts.
- Response times differ between local and directory users, so an
  attacker who can time logins may tell them apart. The account's
  existence is still not revealed beyond what the local path already
  equalizes.
- An administrator can still set a local password for a directory user,
  but it is never used. Refusing it in the console and the API is left
  for later.
- OIDC comes next, in its own change.
