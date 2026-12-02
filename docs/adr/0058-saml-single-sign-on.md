# ADR-0058: SAML 2.0 single sign-on

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0031](0031-oidc-single-sign-on.md) (OpenID Connect
  single sign-on), [ADR-0043](0043-access-relay.md) (access relays)

## Context

P2 lists SAML 2.0 (EP-IAM-09). Many organizations still federate through
ADFS, Shibboleth, or SAML applications of Entra ID, Okta and Keycloak, and
will not open an OpenID Connect client for a bastion. The OpenID Connect
login (ADR-0031) already has what SAML needs around the protocol: users
linked by an immutable identifier per provider, group mappings, the
delegated or local second factor, single-use login rows bound to the
browser, the audit of refusals.

SAML adds two difficulties. The response is posted by the identity
provider's page, a cross-site POST, which a SameSite=Lax cookie does not
accompany: the browser binding of ADR-0031 cannot be checked there. And
SAML's attack surface lies in XML signature handling (signature wrapping,
comments in NameID, unsigned parts), where a hand-written verifier is the
classic mistake.

## Decision

- **Same tables, one more protocol.** A SAML provider is a row of
  `identity_providers` with `protocol = 'saml'` (migration 0049): the
  identity provider's metadata, as the administrator gave it, in
  `idp_metadata`; its entity ID in `issuer`; BastionOS' own entity ID in
  `client_id`. It shares users (`sso_identities`, keyed by NameID), group
  mappings, the login page and the audit with OpenID Connect providers.
  No client secret, and never offered through access relays (both checked
  by the database).
- **Library.** `github.com/russellhaering/gosaml2` with
  `russellhaering/goxmldsig` (both Apache-2.0) verify responses: signature
  of the response or of the assertion by a certificate of the metadata
  (several certificates are accepted, which is how a signing certificate
  is rotated: paste metadata with both), issuer, status, destination and
  recipient (the assertion consumer service), bearer confirmation and its
  expiry. BastionOS adds what the library leaves to its caller: SHA-1
  signatures and digests refused, `InResponseTo` of the response and of
  the assertion's confirmation equal to the request's ID, exactly one
  assertion, at least one audience restriction naming BastionOS' entity
  ID, and the conditions' validity window. `crewjam/saml` was tried first
  and dropped: its response parsing is subject to GO-2026-6909 (a
  nil-pointer panic and a namespace-blind NameID), with no fix released;
  it remains only as the identity provider of the tests. No encrypted assertions, no signed requests: the AuthnRequest
  carries nothing secret, and the response is protected by its signature
  and by TLS.
- **BastionOS' entity ID** is the address of its metadata,
  `<BASTION_PUBLIC_URL>/api/v1/auth/sso/saml/<provider>/metadata`, fixed
  when the provider is created: a later change of the public URL does not
  break the trust set up at the identity provider. Creating a SAML
  provider needs the public URL. The metadata is public, like any SAML
  metadata, and offers only the HTTP-POST assertion consumer service, at
  `/api/v1/auth/sso/saml/acs`; no logout service, no keys.
- **Sign-in started by BastionOS only.** `GET /auth/sso/{id}/start` sends
  an AuthnRequest with the HTTP-Redirect binding; its ID is kept on the
  login row (in `nonce`; the row has no PKCE verifier). A response is
  accepted only if it answers that request: no sign-in started at the
  identity provider, which has no state to bind to a browser.
- **The response is parked, then checked with the browser's cookie.** The
  assertion consumer service only stores the posted response on the login
  named by `RelayState` (column `sso_logins.saml_response`, once, while
  the login is waiting) and answers a page of this origin that goes on to
  `/auth/sso/callback?state=…`. That navigation carries the binding
  cookie: the callback consumes the row, checks the binding, the relay and
  the expiry as for OpenID Connect, then verifies the response. A response
  posted for someone else's login cannot be finished without their
  browser, and each response can be tried once: replay protection comes
  from the single-use row and `InResponseTo`, without an assertion ID
  cache.
- **Identity.** Users are linked by `(provider, NameID)`. A transient
  NameID (a new value at each login) is refused (`transient_name_id`).
  Claims are the NameID (`NameID`) and each attribute under its Name and
  its FriendlyName; one value is a string, several a list. Defaults:
  username `NameID`, display name `displayName`, e-mail `email`, groups
  none; attribute names may be URIs (up to 256 characters). The
  `AuthnContextClassRef` goes into the audit event. Refusals are audited
  with method `saml`.
- **Console.** The identity provider form chooses the protocol at
  creation; SAML takes the metadata (pasted or loaded from a file) and
  shows what to declare at the identity provider: BastionOS' metadata
  address, its entity ID and its assertion consumer service.

## Consequences

- SAML and OpenID Connect providers share one login flow, one audit and
  one screen; the differences are confined to `internal/sso/saml.go`.
- An identity provider whose metadata changes (new certificate) needs the
  new metadata pasted; it is not fetched automatically. Its entity ID
  cannot change once users have signed in (as the OpenID Connect issuer).
- Not done: single logout, encrypted assertions, signed AuthnRequests,
  IdP-initiated sign-in, metadata fetched from a URL, SAML through access
  relays. Each can be added without changing the stored data.
