# ADR-0103: SCIM 2.0 provisioning from an identity provider

- Status: Accepted (2026-11-25)
- Date: 2026-11-25
- Builds on: [ADR-0031](0031-oidc-single-sign-on.md) (OpenID Connect),
  [ADR-0058](0058-saml-single-sign-on.md) (SAML),
  [ADR-0098](0098-community-core-and-enterprise-build.md) (editions)

## Context

With single sign-on, a user exists in BastionOS only after their first
sign-in, and someone who leaves the company keeps an account until an
administrator disables it. Customers on Microsoft Entra ID or Okta expect the
provider to push users and groups and to deactivate leavers at once: SCIM 2.0
(RFC 7643, RFC 7644). JumpServer does not offer it; Teleport and CyberArk do.

## Decision

1. **One bearer token per identity provider**, made in **Identity providers →
   provider → SCIM** by holders of the right to change providers. It is shown
   once (`bscim_…`), only its SHA-256 is kept (migration 0079,
   `scim_tokens`), and making a new one replaces the old. Revoking it stops
   provisioning at once. The provider's base URL is
   `{BASTION_PUBLIC_URL}/api/v1/scim/v2/{providerId}`; a token opens that
   provider only, and only while the provider is active.
2. **Endpoints**: `ServiceProviderConfig`, `ResourceTypes`, `Users` and
   `Groups` (list with `startIndex`/`count` up to 500, one `attr eq "value"`
   filter on `userName`, `externalId`, `displayName` or `id`, get, create,
   replace, PATCH, delete). The PATCH dialects of Entra ID (boolean strings,
   capitalized operations) and Okta (operations without a path) are read.
3. **Users**: SCIM creates members of the provider's organization, linked to
   the provider. A user name already taken in the installation is a
   `409 uniqueness` conflict: **SCIM never takes over an existing user**. The
   user name cannot change (`mutability`). `active: false` and DELETE
   disable the user, which revokes their sessions. SCIM activates again
   only a user it disabled itself and nobody disabled since: a user an
   administrator disabled stays disabled whatever the provider sends
   (`scim.user_activation_refused` in the audit, the other attributes are
   taken), and a replacement without `active` keeps the status (amended
   30 November 2026, PT3-AUTH-01; premium migration 0003). DELETE also unlinks them
   from SCIM and drops their SCIM memberships, but keeps the user for the
   audit trail. At their first sign-in through the same provider, a SCIM
   user not yet linked to a subject or NameID is linked by user name; users
   of other providers or local users never are.
4. **Groups**: SCIM creates BastionOS groups of the organization (the display
   name turned into a valid group name) and manages their members as rows of
   source `scim`, apart from manual, directory and SSO memberships, which it
   never touches. Members can only be users this provider created. DELETE
   drops the SCIM memberships and disables the group, which rules may name.
5. **Nothing reaches what the provider did not create**: every query is
   scoped to the provider's `scim_users` and `scim_groups`.
6. **Audit**: each change is an administrative change of the organization
   with `source: scim`; issuing and revoking a token too.
7. **Edition**: Enterprise Basic, beside single sign-on (feature `scim`).
   While the license does not open it, SCIM still answers reads and still
   takes access away: deleting a user or a group, and deactivating a user
   (whose other attributes are then left as they are). Every other change
   gets `403 EDITION_REQUIRED`. A license that ends never keeps a leaver
   in. LDAP and Active Directory synchronization stay Community.

## Consequences

- Leavers lose access as soon as the provider pushes the change, without
  waiting for an administrator.
- Not done: OAuth client credentials instead of a static token, bulk
  operations, sorting, filters other than `eq`, and `/Me`. Enterprise user
  extension attributes are accepted and ignored.
