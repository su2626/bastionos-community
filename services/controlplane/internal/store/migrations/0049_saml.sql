-- 0049: single sign-on with SAML 2.0 (EP-IAM-09, ADR-0058).
--
-- A SAML identity provider is a row of identity_providers with protocol
-- 'saml', beside the OpenID Connect ones, and shares their users, links
-- (sso_identities, by NameID), group mappings and logins:
--
-- * idp_metadata: the identity provider's metadata (XML) as the
--   administrator gave it; its entity ID is kept in `issuer` and BastionOS'
--   own entity ID in `client_id`. Neither needs to be an http(s) address
--   for SAML. Attribute names are often URIs: the claim columns accept
--   them.
-- * A login in progress keeps the AuthnRequest ID in `nonce` and has no
--   PKCE verifier. The identity provider posts the response cross-site,
--   which does not carry the browser binding cookie (SameSite=Lax): the
--   response is parked on the login row (`saml_response`) and checked when
--   the browser comes back to the callback, with its cookie.

ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_protocol_check;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_protocol_check CHECK (protocol IN ('oidc', 'saml'));
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_issuer_check;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_issuer_check CHECK (length(issuer) <= 512 AND
  CASE protocol WHEN 'oidc' THEN issuer ~ '^https?://[^[:space:][:cntrl:]?#]+$'
    ELSE issuer ~ '^[^[:space:][:cntrl:]]+$' END);
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_username_claim_check;
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_display_name_claim_check;
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_email_claim_check;
ALTER TABLE identity_providers DROP CONSTRAINT identity_providers_groups_claim_check;
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_claims_check CHECK (
  length(username_claim) <= 256 AND username_claim ~ '^[^[:space:][:cntrl:]]+$'
  AND length(display_name_claim) <= 256 AND display_name_claim ~ '^[^[:space:][:cntrl:]]+$'
  AND length(email_claim) <= 256 AND email_claim ~ '^[^[:space:][:cntrl:]]+$'
  AND length(groups_claim) <= 256 AND groups_claim ~ '^[^[:space:][:cntrl:]]*$');

ALTER TABLE identity_providers ADD COLUMN idp_metadata text CHECK (length(idp_metadata) <= 262144);
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_saml_metadata
  CHECK ((protocol = 'saml') = (idp_metadata IS NOT NULL));
-- SAML has no client secret, and is not offered through access relays.
ALTER TABLE identity_providers ADD CONSTRAINT identity_providers_saml_fields
  CHECK (protocol = 'oidc' OR (client_secret_ref IS NULL AND NOT through_relays));
GRANT INSERT (idp_metadata), UPDATE (idp_metadata) ON identity_providers TO bastionos_app;

ALTER TABLE sso_logins DROP CONSTRAINT sso_logins_verifier_check;
ALTER TABLE sso_logins ADD CONSTRAINT sso_logins_verifier_check CHECK (verifier = '' OR length(verifier) BETWEEN 43 AND 128);
ALTER TABLE sso_logins ADD COLUMN saml_response bytea CHECK (length(saml_response) <= 262144);
GRANT UPDATE (saml_response) ON sso_logins TO bastionos_app;
