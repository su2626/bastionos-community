-- 0006: target inventory (EP-INV-01, docs/features/INVENTORY.md): nodes,
-- assets, their protocols and accounts.
--
-- * Everything is tenant-scoped (org_id + bastionos_enable_tenant_rls), and
--   every reference between these tables is a composite (org_id, id)
--   foreign key, so nothing can point across organizations even if RLS
--   were bypassed.
-- * Nodes form a tree per organization (parent_id NULL at the top). A node
--   is deleted only when empty: the RESTRICT foreign keys of child nodes
--   and assets refuse the rest. Cycles are prevented by the repository,
--   under a per-organization advisory lock.
-- * Assets and accounts are never deleted (sessions and audit events will
--   refer to them): they are disabled.
-- * Platforms are defined in code (package inventory); the database only
--   constrains the identifier format, like role names (ADR-0020).
-- * No secret is stored here. accounts.secret_ref names where the secret
--   lives in OpenBao; it is written by the secrets service (EP-SEC-02),
--   never by the inventory API, and the application role cannot set it yet.

CREATE TABLE nodes (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES organizations(id),
  parent_id   uuid,
  name        text NOT NULL CHECK (name ~ '^[^[:cntrl:]/]{1,128}$' AND name = btrim(name)),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  CONSTRAINT nodes_not_own_parent CHECK (parent_id IS NULL OR parent_id <> id),
  FOREIGN KEY (org_id, parent_id) REFERENCES nodes (org_id, id) ON DELETE RESTRICT
);
-- Sibling names are unique regardless of case; top-level nodes are
-- siblings of each other.
CREATE UNIQUE INDEX nodes_sibling_name ON nodes (org_id, coalesce(parent_id, '00000000-0000-0000-0000-000000000000'), lower(name));
CREATE INDEX nodes_parent ON nodes (org_id, parent_id);
SELECT bastionos_enable_tenant_rls('nodes');

CREATE TABLE assets (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES organizations(id),
  name        text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,200}$' AND name = btrim(name)),
  address     text NOT NULL CHECK (length(address) BETWEEN 1 AND 253),
  platform    text NOT NULL CHECK (platform ~ '^[a-z][a-z0-9_]{0,39}$'),
  node_id     uuid,
  description text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, node_id) REFERENCES nodes (org_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX assets_name ON assets (org_id, lower(name));
CREATE INDEX assets_node ON assets (org_id, node_id);
SELECT bastionos_enable_tenant_rls('assets');

-- The protocols an asset is reached with, one port each. Replaced as a
-- whole when an asset is updated.
CREATE TABLE asset_protocols (
  org_id    uuid NOT NULL,
  asset_id  uuid NOT NULL,
  protocol  text NOT NULL CHECK (protocol ~ '^[a-z][a-z0-9]{0,19}$'),
  port      integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
  PRIMARY KEY (org_id, asset_id, protocol),
  FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE CASCADE
);
SELECT bastionos_enable_tenant_rls('asset_protocols');

CREATE TABLE accounts (
  id              uuid PRIMARY KEY,
  org_id          uuid NOT NULL REFERENCES organizations(id),
  asset_id        uuid NOT NULL,
  username        text NOT NULL CHECK (username ~ '^[^[:cntrl:][:space:]]{1,128}$'),
  credential_type text NOT NULL CHECK (credential_type IN ('password', 'ssh_key')),
  privileged      boolean NOT NULL DEFAULT false,
  description     text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  secret_ref      text CHECK (secret_ref IS NULL OR length(secret_ref) BETWEEN 1 AND 512),
  status          text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id)
);
-- Usernames are unique per asset. They are compared exactly: some targets
-- (databases, Unix) treat case as significant.
CREATE UNIQUE INDEX accounts_username ON accounts (org_id, asset_id, username);
SELECT bastionos_enable_tenant_rls('accounts');

-- Column-level grants: identifiers and organizations are immutable; assets
-- and accounts are never deleted; secret_ref is not writable by the
-- application until the secrets service exists (EP-SEC-02).
GRANT SELECT ON nodes, assets, asset_protocols, accounts TO bastionos_app;
GRANT INSERT (id, org_id, parent_id, name), DELETE ON nodes TO bastionos_app;
GRANT UPDATE (parent_id, name, updated_at) ON nodes TO bastionos_app;
GRANT INSERT (id, org_id, name, address, platform, node_id, description) ON assets TO bastionos_app;
GRANT UPDATE (name, address, platform, node_id, description, status, updated_at) ON assets TO bastionos_app;
GRANT INSERT (org_id, asset_id, protocol, port), DELETE ON asset_protocols TO bastionos_app;
GRANT INSERT (id, org_id, asset_id, username, credential_type, privileged, description) ON accounts TO bastionos_app;
GRANT UPDATE (credential_type, privileged, description, status, updated_at) ON accounts TO bastionos_app;
