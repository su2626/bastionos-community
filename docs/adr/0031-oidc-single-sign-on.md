# ADR-0031: Single sign-on through OpenID Connect, per organization, with users linked by subject

- Status: Accepted (2026-11-18)
- Date: 2026-11-18
- Builds on: [ADR-0019](0019-local-authentication-and-sessions.md), [ADR-0022](0022-totp-mfa.md), [ADR-0030](0030-directory-login.md)

## Context

The specification (docs/features/IAM-SSO-AD-SYNC.md) asks for OIDC with
the authorization code flow and PKCE, state and nonce checks, key rotation,
and issuer and audience validation. It names Microsoft Entra ID, Keycloak,
Okta and any provider that follows the standard. Organizations configure
their own providers, isolated from each other.

## Decision

- **One provider belongs to one organization.** An organization
  administrator configures it: issuer, client, scopes, the claims for
  username, display name, e-mail and groups, whether unknown users are
  created, the second-factor policy, and whether the login page offers it
  (`identity_providers`, tenant RLS). The client secret lives in OpenBao
  (`orgs/<org>/identity-providers/<id>`, write-only API). A public client
  has none. Endpoints: `/orgs/{org}/identity-providers`, with a test of
  discovery.
- **Authorization code with PKCE (S256), state, nonce, and a browser
  binding.** `GET /auth/sso/{provider}/start` stores a login row
  (`sso_logins`, 10 minutes) holding hashes of the state and of a random
  binding, the nonce, the verifier and where to return. It sets the binding
  in the cookie `__Host-bastionos_sso` (SameSite=Lax, so it comes back on
  the provider's redirect) and redirects to the provider.
  `GET /auth/sso/callback` deletes the row whatever happens (single use).
  It checks expiry and the binding in constant time. It exchanges the code
  with the verifier, then verifies the ID token with go-oidc: signature
  against the provider's keys, fetched again on an unknown key ID; issuer;
  audience; expiry. It then checks the nonce and that a subject is present.
- **Users are linked by `(provider, sub)`, never by username or e-mail.**
  `sso_identities` holds the link; one user has one link at most. A known
  subject logs in as its user. An unknown subject creates a user, a member
  of the provider's organization, when `create_users` is on. The username
  comes from the configured claim and must be free: a taken username is
  refused (`username_taken`), so an existing account cannot be captured.
  Linking existing users is left for an administrator action later.
  Subjects are unique only within one issuer, so the issuer of a provider
  users have logged in with cannot change (409
  `IDENTITY_PROVIDER_ISSUER_LOCKED`): another provider is created instead.
- **User names** (amended 2026-12-30) are ASCII here: accented Latin
  letters lose their accents ("Gaëlle" is `gaelle`), as a directory's do
  (ADR-0029). Another account that has the name already is still refused.
- **A user the provider no longer accepts** (amended 2026-12-30). The
  provider signs someone in once, and what they open here outlives its
  opinion of them. New OpenID Connect providers ask for `offline_access`,
  and the refresh token of each user is kept, sealed as the second factors
  are (`sso_refresh_tokens`). It is redeemed each minute for the users who
  hold a session, a token or an open connection, and before an SSH key opens
  a session. `invalid_grant` (the user was disabled or removed, or signed
  out everywhere) disables them here as a directory's synchronization does:
  sessions, API and database tokens and connections end, SSH keys stay,
  refused meanwhile. Their next sign-in through the provider activates them
  again, unless someone else disabled them since. Any other answer, or none,
  changes nothing and is logged. Nobody is disabled when more than ten users
  and half of those asked about are refused at once, nor is the last
  administrator of the installation.
  - A provider that publishes `scopes_supported` without `offline_access`
    (Google) is not asked for it. Providers created before keep their
    scopes: add `offline_access`, then users sign in once.
  - SAML has nothing of the kind: disable the user in BastionOS too, or use
    SCIM or OpenID Connect.
- **Groups.** When a groups claim is configured, the values mapped to
  BastionOS groups (`sso_group_mappings`) give memberships with source
  `sso`, aligned at each login: added and removed, with audit. Manual and
  directory memberships are never touched. Once the groups claim is
  cleared, the memberships the provider granted go at the next login.
- **The session.** The callback answers with a short HTML page that
  refreshes to the return path, not a 302. The session cookie is
  SameSite=Strict and a cross-site redirect would not carry it on the next
  request. The return path is checked: a local path only, never `//`,
  `\`, control characters or `/api/`.
- **Second factor.** By default (`mfa: provider`) the provider's
  authentication counts as complete: the session is opened with its second
  factor done, and the audit says `second_factor: provider`. With
  `mfa: local` the BastionOS TOTP is asked as for a local user, and an
  administrator without one must enrol (ADR-0022).
- **No local password.** A user an identity provider owns has none: a
  password login (console, gateways) is refused with reason
  `use_single_sign_on`, audited with `method: oidc`, answered as invalid
  credentials.
- **Refusals** are audited as `auth.login.failed` with `method: oidc`, the
  provider and the reason: `unknown_state`, `expired_state`,
  `browser_mismatch`, `provider_disabled`, `provider_error`,
  `provider_unavailable`, `code_rejected`, `invalid_id_token`,
  `nonce_mismatch`, `not_provisioned`, `invalid_username`,
  `username_taken`, `not_member`, `user_disabled`. The browser goes back to
  `/login?sso_error=SSO_FAILED` (or `SSO_UNAVAILABLE`,
  `PROVIDER_DISABLED`, `PROVIDER_UNAVAILABLE`, `RATE_LIMITED`); no detail
  is shown. Amended 2026-12-30: someone the provider did sign in is told why
  BastionOS refuses them (`SSO_USERNAME_INVALID`, `SSO_USERNAME_TAKEN`,
  `SSO_NOT_PROVISIONED`, `SSO_USER_DISABLED`).
- **Finding the provider before any organization.** As for directories, a
  SELECT-only policy keyed on a setting and two functions
  (`bastionos_sso_provider`, `bastionos_login_providers`) read one provider,
  or the list for the login page, across organizations.
- **Configuration.** `BASTION_PUBLIC_URL` gives the redirect URI
  (`<public URL>/api/v1/auth/sso/callback`). Without it, single sign-on is
  off and the login page offers nothing. Issuers must be https, or http on
  a loopback address. `BASTION_SSO_ALLOW_HTTP_ISSUERS` lifts that for a
  demonstration only. `BASTION_SSO_CA_FILE` (amended 2026-12-30; Helm:
  `controlplane.ssoCAConfigMap`) adds the authority of a provider whose
  certificate is private to the system's roots.

## Rejected

- Linking by e-mail or username at first login: an attacker who controls
  a provider claim could take over a local account.
- Keeping the state in a signed cookie only: the database row makes it
  single use and lets an expired login be refused without trusting the
  browser.
- A 302 from the callback: the Strict session cookie would be lost on the
  first request.
- One installation-wide provider: organizations are isolated tenants and
  each brings its own.

## Consequences

- SSO users use the console and its web terminal. Native SSH clients need
  a password today, so they cannot use them until gateway keys or tokens
  exist.
- Logout ends the BastionOS session only; signing out at the provider
  (RP-initiated logout) comes later.
- The display name and e-mail are taken at creation and not refreshed at
  each login.
- SAML and SCIM remain to be done.
