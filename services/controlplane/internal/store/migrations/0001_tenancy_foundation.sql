-- 0001: tenancy foundation (ADR-0004, EP-PLAT-01).
--
-- * bastionos_app: NOLOGIN role every runtime transaction switches to with
--   SET LOCAL ROLE. It is neither superuser nor table owner, so row-level
--   security always applies to it, even when the login user owns the tables.
-- * bastionos_current_org(): the organization of the current transaction,
--   from SET LOCAL bastionos.org_id. NULL when unset, so tenant policies
--   match no row (fail closed).
-- * bastionos_enable_tenant_rls(table): the only supported way to make a
--   table tenant-scoped. A schema test asserts that every table with an
--   org_id column went through it.
-- * organizations: the tenant registry (global, not tenant-scoped).

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bastionos_app') THEN
    CREATE ROLE bastionos_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END
$$;

-- The login user that runs the control plane must be able to SET ROLE
-- bastionos_app. When the migrator and the runtime user differ, the DBA
-- grants the role to the runtime user (see docs/features/DATABASE-SCHEMA.md).
DO $$
BEGIN
  IF NOT pg_has_role(current_user, 'bastionos_app', 'MEMBER') THEN
    EXECUTE format('GRANT bastionos_app TO %I', current_user);
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO bastionos_app;

CREATE FUNCTION bastionos_current_org() RETURNS uuid
  LANGUAGE sql STABLE PARALLEL SAFE
  AS $$ SELECT NULLIF(current_setting('bastionos.org_id', true), '')::uuid $$;

CREATE FUNCTION bastionos_enable_tenant_rls(tbl regclass) RETURNS void
  LANGUAGE plpgsql
  AS $$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
  EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', tbl);
  EXECUTE format(
    'CREATE POLICY tenant_isolation ON %s USING (org_id = bastionos_current_org()) WITH CHECK (org_id = bastionos_current_org())',
    tbl);
END
$$;

CREATE TABLE organizations (
  id           uuid PRIMARY KEY,
  slug         text NOT NULL UNIQUE
               CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
  display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
  is_system    boolean NOT NULL DEFAULT false,
  status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

-- Exactly one system organization: it holds installation-wide administrators.
CREATE UNIQUE INDEX organizations_single_system ON organizations (is_system) WHERE is_system;

-- The system organization cannot be disabled or demoted.
ALTER TABLE organizations ADD CONSTRAINT organizations_system_active
  CHECK (NOT is_system OR status = 'active');

INSERT INTO organizations (id, slug, display_name, is_system)
VALUES ('00000000-0000-0000-0000-000000000001', 'system', 'System', true);

-- Column-level grants: the application can neither create a system
-- organization nor demote the existing one, and never deletes organizations
-- (they are disabled, so audit events keep a resolvable org_id).
GRANT SELECT ON organizations TO bastionos_app;
GRANT INSERT (id, slug, display_name, status) ON organizations TO bastionos_app;
GRANT UPDATE (display_name, status, updated_at) ON organizations TO bastionos_app;
