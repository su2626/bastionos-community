-- 0079: SCIM 2.0 provisioning from an identity provider (ADR-0103).
--
-- * An identity provider may hold one SCIM token. Only its SHA-256 is
--   kept; the token is shown once, when it is made.
-- * Users created through SCIM are linked to the provider that created
--   them (scim_users, SCIM id = the BastionOS user ID). At their first
--   single sign-on through that provider they are linked by user name,
--   which only holds for users this provider created.
-- * Groups created through SCIM are BastionOS groups (scim_groups); the
--   memberships SCIM gives are rows of source 'scim'.

CREATE TABLE scim_tokens (
  org_id        uuid NOT NULL,
  provider_id   uuid NOT NULL,
  token_hash    bytea NOT NULL CHECK (length(token_hash) = 32),
  created_at    timestamptz NOT NULL DEFAULT now(),
  created_by    uuid REFERENCES users(id),
  last_used_at  timestamptz,
  PRIMARY KEY (org_id, provider_id),
  FOREIGN KEY (org_id, provider_id) REFERENCES identity_providers (org_id, id) ON DELETE CASCADE
);
SELECT bastionos_enable_tenant_rls('scim_tokens');

CREATE TABLE scim_users (
  org_id       uuid NOT NULL,
  provider_id  uuid NOT NULL,
  user_id      uuid NOT NULL REFERENCES users(id),
  external_id  text CHECK (external_id IS NULL OR length(external_id) BETWEEN 1 AND 256),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, provider_id, user_id),
  UNIQUE (user_id),
  FOREIGN KEY (org_id, provider_id) REFERENCES identity_providers (org_id, id)
);
CREATE UNIQUE INDEX scim_users_external ON scim_users (org_id, provider_id, external_id) WHERE external_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('scim_users');

CREATE TABLE scim_groups (
  org_id       uuid NOT NULL,
  provider_id  uuid NOT NULL,
  group_id     uuid NOT NULL,
  external_id  text CHECK (external_id IS NULL OR length(external_id) BETWEEN 1 AND 256),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, group_id),
  FOREIGN KEY (org_id, provider_id) REFERENCES identity_providers (org_id, id),
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id)
);
CREATE UNIQUE INDEX scim_groups_external ON scim_groups (org_id, provider_id, external_id) WHERE external_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('scim_groups');

ALTER TABLE group_members DROP CONSTRAINT group_members_source_check;
ALTER TABLE group_members ADD CONSTRAINT group_members_source_check CHECK (source IN ('manual', 'directory', 'sso', 'scim'));

GRANT SELECT, INSERT, DELETE ON scim_tokens TO bastionos_app;
GRANT UPDATE (token_hash, created_at, created_by, last_used_at) ON scim_tokens TO bastionos_app;
GRANT SELECT, INSERT, DELETE ON scim_users TO bastionos_app;
GRANT UPDATE (external_id, updated_at) ON scim_users TO bastionos_app;
GRANT SELECT, INSERT, DELETE ON scim_groups TO bastionos_app;
GRANT UPDATE (external_id, updated_at) ON scim_groups TO bastionos_app;
