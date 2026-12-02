-- 0039: custom roles (ADR-0045). An organization defines a role by
-- choosing permissions; it is bound to a member or a group like a built-in
-- role, and the permissions of all the roles held add up.
--
-- The names of the permissions a role may hold are checked in code
-- (package authz): the list grows with the product, and what is stored is
-- filtered against it again when permissions are evaluated, so a name the
-- code no longer knows grants nothing. A custom role never holds an
-- installation permission, nor roles:write.
--
-- A role that is still bound cannot be deleted (foreign key, RESTRICT).

CREATE TABLE custom_roles (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES organizations(id),
  name        text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,100}$' AND name = btrim(name)),
  description text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  permissions text[] NOT NULL CHECK (cardinality(permissions) BETWEEN 1 AND 64),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  created_by  uuid REFERENCES users(id),
  UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX custom_roles_name ON custom_roles (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('custom_roles');

GRANT SELECT, DELETE ON custom_roles TO bastionos_app;
GRANT INSERT (id, org_id, name, description, permissions, created_by) ON custom_roles TO bastionos_app;
GRANT UPDATE (name, description, permissions, updated_at) ON custom_roles TO bastionos_app;

-- A binding gives either a built-in role or a custom one.
ALTER TABLE role_bindings ALTER COLUMN role DROP NOT NULL,
  ADD COLUMN custom_role_id uuid,
  ADD FOREIGN KEY (org_id, custom_role_id) REFERENCES custom_roles (org_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT role_bindings_one_role CHECK ((role IS NULL) <> (custom_role_id IS NULL));
CREATE UNIQUE INDEX role_bindings_custom_user ON role_bindings (org_id, custom_role_id, user_id)
  WHERE custom_role_id IS NOT NULL AND user_id IS NOT NULL;
CREATE UNIQUE INDEX role_bindings_custom_group ON role_bindings (org_id, custom_role_id, group_id)
  WHERE custom_role_id IS NOT NULL AND group_id IS NOT NULL;
GRANT INSERT (custom_role_id) ON role_bindings TO bastionos_app;
