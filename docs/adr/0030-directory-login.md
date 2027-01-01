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
- **What Active Directory says of the account** (amended 2026-12-30, after
  trials against Windows Server 2022). At sign-in, `accountExpires` and the
  computed attributes are read with the entry: an expired account
  (`expired_in_directory`) and a locked one (`locked_in_directory`) are
  refused, by password and by SSH key; so is an SSH key while the password
  has to be changed (`password_expired_in_directory`), since a key must not
  get around what a password meets. The reason Active Directory gives in a
  refused bind goes into the audit event, `restricted_in_directory` included
  (logon hours, workstations).
- **Telling the user that their password has to be changed** (amended
  2026-12-30). Active Directory says so of the right password only: the
  client gets `PASSWORD_EXPIRED` instead of "invalid credentials", and it
  counts as no failure.
- **BastionOS never locks an Active Directory account** (amended 2026-12-30).
  A wrong password given here counts in the domain, so anyone who reaches the
  sign-in page could have locked somebody else's Windows account. Before a
  password is sent, the account's recent failures (`badPwdCount`,
  `badPasswordTime`) are compared with the domain's policy
  (`lockoutThreshold`, `lockOutObservationWindow`): when two failures at most
  are left (one when the domain allows fewer than five), the password is not
  sent and the reason is `directory_lockout_near`. The answer is "invalid
  credentials", as for a locked account, so that it does not tell that the
  account exists. The user waits for the domain's observation window, or an
  administrator unlocks them. A user's passwords are checked one at a time.
  Limits: a domain that locks after one failure cannot be protected; a
  fine-grained password policy is not readable by an ordinary bind account
  and is not seen; `badPwdCount` is each domain controller's own, so attempts
  spread over fallback servers count apart; two control planes checking the
  same user at the same moment may send one password more, which the reserve
  covers.
- **The method of the first factor is kept** (amended 2026-12-30) through the
  second one (`sessions.method`, migration 0112): the events of the second
  factor said `local` for a directory user. Attempts refused because a
  username failed too often leave one `auth.login.failed` event per wait
  (`too_many_failures`).
- **Windows names** (amended 2026-12-30). A user of an Active Directory may
  sign in, in the console and through the SSH gateway, as
  `bob@corp.example` (their `userPrincipalName`, or their short name in the
  directory's domain) or `CORP\bob`, accents included or not. A username
  written that way here comes first, and a principal name that two
  directories give is nobody's. Every way of writing a name counts for the
  same user when failures are counted. The names are those of the last run.
- **No cross-organization shadowing** (amended 2027-01-01, migration 0118). A
  `name@domain` or `DOMAIN\name` is resolved across every organization, so a
  directory must not be able to register the `userPrincipalName`, or the
  literal username, of a user of another organization and capture its
  sign-in. Both `dns_domain`/`netbios_name` and the `userPrincipalName` come
  from the directory itself, so either side of the name can be forged (the
  attacker registers the victim's UPN, or declares the victim's domain and
  creates a short user with the UPN's user-part). The rule is therefore
  symmetric: the resolution gathers every claim on the typed name — the
  literal username, the `userPrincipalName`, and the short name whose own
  directory owns the domain — and resolves only when all of them point to the
  same organization. A name claimed by two organizations is nobody's, in both
  directions, so the password is bound to no directory. A local account
  written exactly still comes first, and a domain no other organization owns
  still resolves a unique principal, so an alternative `userPrincipalName`
  suffix (UPN domain ≠ `dns_domain`, common with Microsoft 365) and a
  directory whose username is the e-mail keep working. Enforced at the
  sign-in resolution (`bastionos_user_by_alias`, `iam.CanonicalUsername`), so
  the order in which directories synchronized does not matter.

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
