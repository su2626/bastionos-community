-- 0002: identities (EP-IAM-01, ADR-0004): users, organization memberships,
-- groups and group memberships.
--
-- * Users are global to the installation (ADR-0004): one account, one
--   password, one disable switch, whatever the number of organizations it
--   belongs to. `users` therefore has no org_id and no row-level security.
--   What an organization sees of users goes through `org_members`, which is
--   tenant-scoped.
-- * Groups and memberships are tenant-scoped (org_id +
--   bastionos_enable_tenant_rls). A group membership references the
--   organization membership through a composite foreign key, so a user can
--   only be in a group of an organization they belong to, and a group
--   membership cannot cross organizations even if RLS were bypassed.
-- * Users and groups are never deleted (audit history must keep resolving
--   them): they are disabled. Memberships are deleted when revoked; the
--   audit trail records the change. Removing a user from an organization
--   removes their group memberships there.
-- * Manual and directory group memberships are distinct rows, so a
--   directory sync never removes a membership an administrator granted.
-- * Links to identity providers (LDAP entryUUID/objectGUID, OIDC issuer +
--   subject, SAML NameID) belong to EP-IAM-04/05/09 and will live in their
--   own table keyed by provider; accounts are never linked by name or e-mail.

CREATE TABLE users (
  id           uuid PRIMARY KEY,
  username     text NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._@-]{0,127}$'),
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
  email        text CHECK (email IS NULL OR (length(email) BETWEEN 3 AND 320 AND email LIKE '%_@_%')),
  status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  disabled_at  timestamptz,
  CONSTRAINT users_disabled_at CHECK ((status = 'disabled') = (disabled_at IS NOT NULL))
);
CREATE UNIQUE INDEX users_username ON users (username);

CREATE TABLE org_members (
  org_id     uuid NOT NULL REFERENCES organizations(id),
  user_id    uuid NOT NULL REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, user_id)
);
CREATE INDEX org_members_user ON org_members (user_id);
SELECT bastionos_enable_tenant_rls('org_members');

CREATE TABLE groups (
  id           uuid PRIMARY KEY,
  org_id       uuid NOT NULL REFERENCES organizations(id),
  name         text NOT NULL CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$'),
  description  text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id)
);
-- Group names are unique per organization regardless of case.
CREATE UNIQUE INDEX groups_name ON groups (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('groups');

CREATE TABLE group_members (
  org_id     uuid NOT NULL,
  group_id   uuid NOT NULL,
  user_id    uuid NOT NULL,
  source     text NOT NULL CHECK (source IN ('manual', 'directory')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, group_id, user_id, source),
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id),
  FOREIGN KEY (org_id, user_id) REFERENCES org_members (org_id, user_id) ON DELETE CASCADE
);
CREATE INDEX group_members_user ON group_members (org_id, user_id);
SELECT bastionos_enable_tenant_rls('group_members');

-- The organizations a user belongs to, across tenants: needed after login,
-- before any organization scope exists. It is the only cross-tenant read:
-- a second, SELECT-only policy exposes the membership rows of the single
-- user named in bastionos.member_lookup, which only this function sets and
-- clears. It returns active organizations' identifiers only.
CREATE POLICY member_lookup ON org_members FOR SELECT
  USING (user_id = NULLIF(current_setting('bastionos.member_lookup', true), '')::uuid);

CREATE FUNCTION bastionos_user_organizations(p_user uuid) RETURNS SETOF uuid
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
BEGIN
  PERFORM set_config('bastionos.member_lookup', p_user::text, true);
  RETURN QUERY SELECT m.org_id FROM org_members m
    JOIN organizations o ON o.id = m.org_id AND o.status = 'active'
    WHERE m.user_id = p_user ORDER BY m.org_id;
  PERFORM set_config('bastionos.member_lookup', '', true);
END
$$;

-- Column-level grants: identifiers and usernames are immutable for the
-- application; users and groups are never deleted, memberships are.
GRANT SELECT ON users, org_members, groups, group_members TO bastionos_app;
GRANT INSERT (id, username, display_name, email, status, disabled_at) ON users TO bastionos_app;
GRANT UPDATE (display_name, email, status, updated_at, disabled_at) ON users TO bastionos_app;
GRANT INSERT (org_id, user_id), DELETE ON org_members TO bastionos_app;
GRANT INSERT (id, org_id, name, description, status) ON groups TO bastionos_app;
GRANT UPDATE (name, description, status, updated_at) ON groups TO bastionos_app;
GRANT INSERT (org_id, group_id, user_id, source), DELETE ON group_members TO bastionos_app;
