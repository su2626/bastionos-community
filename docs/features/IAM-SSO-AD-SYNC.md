# IAM, SSO, LDAP and Active Directory synchronization

Status: mandatory product specification. This entire baseline belongs to Community and cannot be gated by a premium license.

Implemented (ADR-0029): LDAP/LDAPS and Active Directory **synchronization** of users and groups, per organization: TLS required (LDAPS or StartTLS, optional pinned CA), up to four fallback servers tried in order when one cannot be reached (LDAP high availability, below), bind password in OpenBao, paged searches with Active Directory ranged members, users linked by `entryUUID`/`objectGUID`, nested groups, directory memberships kept apart from manual ones, disabled or departed accounts disabled with their sessions revoked, connection test, dry run, manual and scheduled runs with their history, conflicts recorded, mass-disable and empty-answer guards, group mapping, deletion at any time (a directory that ran is retired, its users disabled and taken back if it is added again, ADR-0115). API: `/orgs/{org}/directories` ([API-AND-EVENTS](../architecture/API-AND-EVENTS.md)).

Implemented (ADR-0030): **login of directory users** by LDAP bind. The user is found again by immutable identifier within the scope, checked enabled, then bound with the password given. There is no local hash and no plaintext or empty-password bind, and login fails closed when the directory is disabled or unreachable. Refusals are audited with their reason. With Active Directory, expired and locked accounts are refused by password and by SSH key, the user is told when their password has to be changed, and the last attempts before the domain's lockout are never used from BastionOS. Connected users are checked with their directory every minute, between two runs.

Implemented (ADR-0031): **OpenID Connect single sign-on**, per organization. Authorization code with PKCE, state, nonce and a browser binding, single-use login rows, ID token signature, issuer, audience and expiry checked, keys fetched again on rotation. Users are linked by `(provider, sub)` and created on first login when allowed (never linked by username or e-mail). Groups come from a claim through a mapping (source `sso`), and the client secret is kept in OpenBao. The second factor is delegated to the provider or asked locally, per provider. Users of a provider have no local password. API: `/auth/sso/*`, `/orgs/{org}/identity-providers`. Configuration: `BASTION_PUBLIC_URL` (the console's address, for the redirect URI; empty turns single sign-on off) and `BASTION_SSO_ALLOW_HTTP_ISSUERS` (demonstration only).

Implemented (ADR-0058): **SAML 2.0 single sign-on**, beside OpenID Connect and sharing its users, group mappings and second-factor setting. The identity provider's metadata is pasted (several signing certificates accepted, for rotation); BastionOS' metadata is published at `/api/v1/auth/sso/saml/{provider}/metadata`, its entity ID fixed at creation. Sign-in starts at BastionOS (HTTP-Redirect AuthnRequest); the response posted to `/api/v1/auth/sso/saml/acs` is parked on the single-use login and verified at the callback, with the browser binding: signature, issuer, audience, destination, validity and `InResponseTo`; SHA-1 refused. Users are linked by `(provider, NameID)`; a transient NameID is refused. Not through external access portals. Not done: single logout, encrypted assertions, IdP-initiated sign-in.

Implemented (ADR-0103, Enterprise Basic): **SCIM 2.0 provisioning**, below.

Not implemented yet: RP-initiated logout, the stale-data authorization policy, and incremental sync.

## Providers and protocols
- Local break-glass account with strong MFA and audited restricted usage.
- OIDC Authorization Code + PKCE, state/nonce checks, JWKS rotation, issuer/audience validation, secure logout policies.
- SAML 2.0 service provider with metadata, signing certificate rotation, response assertions validation and replay protection.
- LDAP/LDAPS and Microsoft Active Directory over secured LDAP (TLS verification, no plaintext bind); user identity/group synchronization and optional bind authentication.
- SCIM 2.0 inbound provisioning of users and groups, with a bearer token per provider and strict tenant isolation (below).
- Compatible identity providers should include Microsoft Entra ID, Keycloak, Okta and generic standards-based providers. Test integrations independently.

## Sync engine
- Configurable scoped base DN, LDAP filters, group nested membership strategy, directory paging, retry/backoff and full + incremental sync where reliable.
- Account mapping uses immutable provider identifiers (e.g. objectGUID / entryUUID), not display name or email alone.
- Keep local roles and directory-sourced memberships distinct; never overwrite manually assigned unrelated permissions silently.
- Map provider groups -> BastionOS groups -> RBAC/ABAC entitlements to assets/accounts/protocols; conflicts default to least privilege.
- Create, update, disable/soft-delete identities; disabled/deleted directory accounts lose new access after sync, and existing sessions are governed by an explicit revocation policy.
- On sync failure or stale directory data, record and alert; fail safe when authorization freshness exceeds defined limit, with tightly controlled emergency access.
- UI: connection test, dry-run preview, attribute/group mapping, sync schedule, last successful sync, counts, failures, conflicts, one-click manual sync, audit trail.
- User count licensing: unique enabled **human privileged users** authorized to launch protected sessions; synced but unentitled directory users do not count. Community has no paid user seat quota.

## Security
- Least-privilege bind account stored in OpenBao; trust pinned CA or managed trust chain; TLS required by default.
- Do not persist passwords or blindly trust provider claims. Respect group changes, disablement, token expiry and session revocation.
- Multi-tenant provider configuration isolation; protect from LDAP injection and account linking confusion.
- Explicit data retention/privacy, no AD password hashes stored by BastionOS.

## Fallback servers (LDAP high availability)

A directory has one address (`url`) and up to four fallback servers (`fallback_urls`), for example the
other domain controllers of an Active Directory domain. Synchronization runs, connection tests and
directory sign-ins all go through the same dial:

- The servers are tried in order: `url`, then each fallback. The next one is tried only when the one
  before **cannot be reached or fails its TLS handshake** (`UNREACHABLE`, `TLS_FAILED`). A refused bind
  is the directory's answer, the same on every server: it is returned at once, so a wrong bind password
  does not multiply failed binds against the account's lockout.
- Each server gets an equal share of what is left of the deadline (15 seconds for a sign-in), so a
  first server that accepts the connection and then stalls does not take all of it.
- Every fallback uses the TLS mode of `url` (all `ldaps://`, or all `ldap://` with StartTLS), the same
  CA bundle and the same bind account; the host name of each is checked against its certificate. A
  fallback repeated, or equal to `url`, is refused. The database checks the same rules (migration 0076).
- In the console, the *Directories* settings take the fallbacks one per line.
- Not an edition feature: directory sign-in and synchronization are Community ([engineering rules](../ENGINEERING-RULES.md)).

Acceptance criteria: a first server refusing connections and a second one answering garbage to TLS
lead to the third; a refused bind stops there; a stalled first server leaves time for the second
(`directory/dial_test.go`); the list is stored, read back, changed and emptied, and an invalid one changes
nothing (`directory/fallback_test.go`).

## A server that DNS does not know

The control plane resolves directory servers with the DNS of its host. When that DNS does not know
the domain controllers (a separate network, a test domain), give their addresses in `.env` and apply:
`BASTION_DIRECTORY_HOSTS=dc1.corp.example=192.0.2.10,dc2.corp.example=192.0.2.11`. The directory keeps
its name in `url`, which its certificate must carry.

## Keycloak and other OpenID Connect providers

Checked with Keycloak 26.8, in OpenID Connect and SAML.

- **A certificate of a private authority.** Put the authority (PEM) on the host, set its path in `.env` as `BASTION_SSO_CA_FILE=/etc/bastionos/sso-ca.crt`, and apply. Helm: a ConfigMap with the key `ca.crt`, named in `controlplane.ssoCAConfigMap`.
- **A user disabled at the provider.** With the scope `offline_access`, asked by default of new providers, they lose their sessions, tokens and connections within about a minute, and their SSH keys at once. For a provider created before, add `offline_access` to its scopes; each user is covered from their next sign-in. In Keycloak the user needs the realm role `offline_access`, which is in the default roles. SAML does not allow it: disable the user in BastionOS too.
- **Accents.** `gaëlle` becomes `gaelle`; the display name keeps its accents.

## SCIM provisioning

An identity provider (OpenID Connect or SAML) can push its users and groups with SCIM 2.0. In **Identity providers → provider → SCIM**, make a token: it is shown once, with the base URL to give the provider, `{BASTION_PUBLIC_URL}/api/v1/scim/v2/{providerId}`. In Entra ID, this is the enterprise application's *Provisioning* (Tenant URL and Secret Token); in Okta, the application's *SCIM connector base URL* with *HTTP Header* authentication and the unique identifier field `userName`.

- Users are created as members of the provider's organization. A user name already taken in the installation is refused (409): SCIM never takes over an existing user. The user name cannot change.
- `active: false` or deleting a user disables them and revokes their sessions; deleting also unlinks them from SCIM. The user is kept for the audit trail.
- A SCIM user signs in through the same provider; at the first sign-in they are linked to the provider's subject or NameID by user name.
- Groups are BastionOS groups of the organization. Their SCIM members (source `scim`) sit apart from manual, directory and SSO memberships, which SCIM never changes. Deleting a group drops its SCIM members and disables it.
- SCIM sees and changes only the users and groups it created. Every change is audited with `source: scim`.
- Revoking the token, or disabling the provider, stops provisioning at once. While the license does not open SCIM, reads still work and so do deleting and deactivating (a license that ends never keeps a leaver in); other changes get `403 EDITION_REQUIRED`.

## Acceptance tests
1. LDAPS sync discovers user, group, nested group and disables a deleted/disabled account without losing audit history.
2. AD group mapping grants authorized Linux assets and revocation removes new access.
3. Invalid TLS certificate and malformed provider responses reject safely.
4. OIDC state/nonce and SAML replay attacks are rejected.
5. A directory sync outage is visible and triggers safe stale-policy handling.
6. No premium license is required for SSO or AD group/user sync.
