-- 0080: masking policies (ADR-0108, docs/features/DATA-MASKING.md).
--
-- A masking policy masks, in the SQL workbench, the values of the columns
-- its patterns name (card numbers, e-mail addresses, phone numbers…), for
-- the users and the accounts it names. Written without users or groups:
-- every member (and still every member's, not nobody's, only while it was
-- written so). No node, asset or account named: every database account.
-- Policies are tried by priority (lowest first), then name; the first
-- that names a column masks it. The gateway masks; the patterns are
-- checked in code (package datamask), the database checks only their
-- number, their size and the method.
--
-- The tables follow those of the command policies (0030): a node named by
-- a masking policy cannot be deleted, an asset or an account named by one
-- is never deleted, only disabled.

CREATE TABLE masking_policies (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES organizations(id),
  name        text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,128}$' AND name = btrim(name)),
  description text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  priority    integer NOT NULL CHECK (priority BETWEEN 1 AND 1000),
  columns     text[] NOT NULL CHECK (cardinality(columns) BETWEEN 1 AND 50),
  method      text NOT NULL CHECK (method IN ('redact', 'partial', 'email', 'hash')),
  keep_start  integer NOT NULL DEFAULT 0 CHECK (keep_start BETWEEN 0 AND 16),
  keep_end    integer NOT NULL DEFAULT 0 CHECK (keep_end BETWEEN 0 AND 16),
  protocols   text[] NOT NULL DEFAULT '{}' CHECK (cardinality(protocols) <= 20),
  everyone    boolean NOT NULL DEFAULT true,
  version     integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT masking_policies_keep CHECK ((method = 'partial') = (keep_start + keep_end > 0)),
  UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX masking_policies_name ON masking_policies (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('masking_policies');

CREATE TABLE masking_policy_subjects (
  org_id     uuid NOT NULL,
  policy_id  uuid NOT NULL,
  user_id    uuid,
  group_id   uuid,
  CONSTRAINT masking_policy_subjects_one CHECK (num_nonnulls(user_id, group_id) = 1),
  FOREIGN KEY (org_id, policy_id) REFERENCES masking_policies (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, user_id) REFERENCES org_members (org_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id)
);
CREATE UNIQUE INDEX masking_policy_subjects_unique ON masking_policy_subjects (org_id, policy_id, coalesce(user_id, group_id));
SELECT bastionos_enable_tenant_rls('masking_policy_subjects');

CREATE TABLE masking_policy_targets (
  org_id      uuid NOT NULL,
  policy_id   uuid NOT NULL,
  node_id     uuid,
  asset_id    uuid,
  account_id  uuid,
  CONSTRAINT masking_policy_targets_one CHECK (num_nonnulls(node_id, asset_id, account_id) = 1),
  FOREIGN KEY (org_id, policy_id) REFERENCES masking_policies (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, node_id) REFERENCES nodes (org_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id),
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id)
);
CREATE UNIQUE INDEX masking_policy_targets_unique ON masking_policy_targets (org_id, policy_id, coalesce(node_id, asset_id, account_id));
CREATE INDEX masking_policy_targets_node ON masking_policy_targets (org_id, node_id) WHERE node_id IS NOT NULL;
CREATE INDEX masking_policy_targets_asset ON masking_policy_targets (org_id, asset_id) WHERE asset_id IS NOT NULL;
CREATE INDEX masking_policy_targets_account ON masking_policy_targets (org_id, account_id) WHERE account_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('masking_policy_targets');

GRANT SELECT, DELETE ON masking_policies, masking_policy_subjects, masking_policy_targets TO bastionos_app;
GRANT INSERT (id, org_id, name, description, status, priority, columns, method, keep_start, keep_end, protocols, everyone)
  ON masking_policies TO bastionos_app;
GRANT UPDATE (name, description, status, priority, columns, method, keep_start, keep_end, protocols, everyone, version, updated_at)
  ON masking_policies TO bastionos_app;
GRANT INSERT ON masking_policy_subjects, masking_policy_targets TO bastionos_app;
