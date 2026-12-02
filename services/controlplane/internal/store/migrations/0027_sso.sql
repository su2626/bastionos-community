-- 0027: single sign-on with OpenID Connect (EP-IAM-03, ADR-0031,
-- docs/features/IAM-SSO-AD-SYNC.md).
--
-- * An identity provider is tenant-scoped. Its client secret lives in
--   OpenBao at orgs/<org>/identity-providers/<id>; the row keeps only the
--   reference.
-- * Users are linked by the provider's subject (`sub`), never by name or
--   e-mail. A user has one such link at most (UNIQUE user_id).
-- * Provider groups (a claim's values) are mapped to BastionOS groups by an
--   administrator. Memberships they give are rows of source "sso", apart
--   from manual and directory ones, and are brought in line at each login.
-- * A login in progress (state, nonce, PKCE verifier, browser binding)
--   is a single-use row: the callback deletes it, so a replayed state
--   finds nothing. Only hashes of the state and of the binding are kept.
-- * At login nothing scopes the transaction to an organization yet: the
--   provider of a login, the providers shown on the login page and a
--   user's link are read through functions, under SELECT-only policies, as
--   bastionos_user_organizations does.

CREATE TABLE identity_providers (
  id                 uuid PRIMARY KEY,
  org_id             uuid NOT NULL REFERENCES organizations(id),
  name               text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,128}$' AND name = btrim(name)),
  protocol           text NOT NULL DEFAULT 'oidc' CHECK (protocol IN ('oidc')),
  issuer             text NOT NULL CHECK (length(issuer) <= 512 AND issuer ~ '^https?://[^[:space:][:cntrl:]?#]+$'),
  client_id          text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 256 AND client_id ~ '^[^[:cntrl:][:space:]]+$'),
  client_secret_ref  text CHECK (client_secret_ref IS NULL
                       OR client_secret_ref ~ ('^orgs/' || org_id::text || '/identity-providers/' || id::text || '@[1-9][0-9]{0,9}$')),
  scopes             text NOT NULL DEFAULT 'openid profile email'
                       CHECK (length(scopes) <= 512 AND scopes ~ '^openid( [A-Za-z0-9_.:/-]{1,128})*$'),
  username_claim     text NOT NULL DEFAULT 'preferred_username' CHECK (username_claim ~ '^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$'),
  display_name_claim text NOT NULL DEFAULT 'name' CHECK (display_name_claim ~ '^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$'),
  email_claim        text NOT NULL DEFAULT 'email' CHECK (email_claim ~ '^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$'),
  groups_claim       text NOT NULL DEFAULT '' CHECK (groups_claim ~ '^([A-Za-z_][A-Za-z0-9_.:-]{0,63})?$'),
  create_users       boolean NOT NULL DEFAULT true,
  mfa                text NOT NULL DEFAULT 'provider' CHECK (mfa IN ('provider', 'local')),
  show_on_login      boolean NOT NULL DEFAULT true,
  status             text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX identity_providers_name ON identity_providers (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('identity_providers');

CREATE TABLE sso_identities (
  org_id        uuid NOT NULL,
  provider_id   uuid NOT NULL,
  subject       text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
  user_id       uuid NOT NULL REFERENCES users(id),
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz,
  PRIMARY KEY (org_id, provider_id, subject),
  UNIQUE (user_id),
  FOREIGN KEY (org_id, provider_id) REFERENCES identity_providers (org_id, id)
);
SELECT bastionos_enable_tenant_rls('sso_identities');

CREATE TABLE sso_group_mappings (
  org_id      uuid NOT NULL,
  provider_id uuid NOT NULL,
  value       text NOT NULL CHECK (length(value) BETWEEN 1 AND 256),
  group_id    uuid NOT NULL,
  PRIMARY KEY (org_id, provider_id, value),
  FOREIGN KEY (org_id, provider_id) REFERENCES identity_providers (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id)
);
SELECT bastionos_enable_tenant_rls('sso_group_mappings');

ALTER TABLE group_members DROP CONSTRAINT group_members_source_check;
ALTER TABLE group_members ADD CONSTRAINT group_members_source_check CHECK (source IN ('manual', 'directory', 'sso'));

-- Logins in progress: global (the provider says the organization), short
-- lived, deleted when used or expired.
CREATE TABLE sso_logins (
  state_hash   bytea PRIMARY KEY CHECK (length(state_hash) = 32),
  provider_id  uuid NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
  binding_hash bytea NOT NULL CHECK (length(binding_hash) = 32),
  nonce        text NOT NULL CHECK (length(nonce) BETWEEN 32 AND 128),
  verifier     text NOT NULL CHECK (length(verifier) BETWEEN 43 AND 128),
  return_to    text NOT NULL CHECK (length(return_to) <= 1024),
  expires_at   timestamptz NOT NULL
);
CREATE INDEX sso_logins_expiry ON sso_logins (expires_at);

CREATE POLICY sso_lookup ON identity_providers FOR SELECT
  USING (id = NULLIF(current_setting('bastionos.sso_provider', true), '')::uuid
    OR (current_setting('bastionos.sso_listing', true) = 'on' AND status = 'active' AND show_on_login));
CREATE POLICY user_lookup ON sso_identities FOR SELECT
  USING (user_id = NULLIF(current_setting('bastionos.member_lookup', true), '')::uuid);

-- The organization of a provider, and whether it is active: what a login
-- needs before it can scope itself to that organization.
CREATE FUNCTION bastionos_sso_provider(p_id uuid)
  RETURNS TABLE (org_id uuid, active boolean)
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
BEGIN
  PERFORM set_config('bastionos.sso_provider', p_id::text, true);
  RETURN QUERY SELECT p.org_id, p.status = 'active' AND o.status = 'active'
    FROM identity_providers p JOIN organizations o ON o.id = p.org_id WHERE p.id = p_id;
  PERFORM set_config('bastionos.sso_provider', '', true);
END
$$;

-- The providers the login page shows: active, opted in, of an active
-- organization. Only their identifier and name.
CREATE FUNCTION bastionos_login_providers()
  RETURNS TABLE (id uuid, name text)
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
BEGIN
  PERFORM set_config('bastionos.sso_listing', 'on', true);
  RETURN QUERY SELECT p.id, p.name FROM identity_providers p
    JOIN organizations o ON o.id = p.org_id AND o.status = 'active'
    ORDER BY lower(p.name), p.id LIMIT 50;
  PERFORM set_config('bastionos.sso_listing', '', true);
END
$$;

-- Whether a user logs in through an identity provider (their local
-- password then opens nothing).
CREATE FUNCTION bastionos_user_sso(p_user uuid) RETURNS boolean
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
DECLARE
  found boolean;
BEGIN
  PERFORM set_config('bastionos.member_lookup', p_user::text, true);
  SELECT EXISTS (SELECT 1 FROM sso_identities i WHERE i.user_id = p_user) INTO found;
  PERFORM set_config('bastionos.member_lookup', '', true);
  RETURN found;
END
$$;

GRANT SELECT, DELETE ON identity_providers TO bastionos_app;
GRANT INSERT (id, org_id, name, protocol, issuer, client_id, scopes, username_claim, display_name_claim, email_claim,
  groups_claim, create_users, mfa, show_on_login) ON identity_providers TO bastionos_app;
GRANT UPDATE (name, issuer, client_id, client_secret_ref, scopes, username_claim, display_name_claim, email_claim,
  groups_claim, create_users, mfa, show_on_login, status, updated_at) ON identity_providers TO bastionos_app;
GRANT SELECT, INSERT ON sso_identities TO bastionos_app;
GRANT UPDATE (last_login_at) ON sso_identities TO bastionos_app;
GRANT SELECT, INSERT, DELETE ON sso_group_mappings TO bastionos_app;
GRANT SELECT, INSERT, DELETE ON sso_logins TO bastionos_app;
