-- 0030: command policies (EP-CMD-01, ADR-0034,
-- docs/features/COMMAND-POLICIES.md).
--
-- A command policy refuses (deny), flags (alert) or explicitly lets through
-- (allow) the commands that match its patterns, for the users and the
-- accounts it names. Written without users or groups: every member (and
-- still every member's, not nobody's, only while it was written so). No node, asset
-- or account named: every account. Policies are tried by priority (lowest
-- first), then name; the first that matches a command decides. The
-- gateways evaluate them; the patterns are checked in code (package
-- cmdpolicy), the database checks only their number and size.
--
-- The version goes up with each change, and a command record keeps the
-- policy's ID, name, version and action: a deleted policy leaves its
-- records readable.

CREATE TABLE command_policies (
  id           uuid PRIMARY KEY,
  org_id       uuid NOT NULL REFERENCES organizations(id),
  name         text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,128}$' AND name = btrim(name)),
  description  text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  priority     integer NOT NULL CHECK (priority BETWEEN 1 AND 1000),
  action       text NOT NULL CHECK (action IN ('allow', 'deny', 'alert')),
  match        text NOT NULL CHECK (match IN ('exact', 'contains', 'regex')),
  patterns     text[] NOT NULL CHECK (cardinality(patterns) BETWEEN 1 AND 50),
  ignore_case  boolean NOT NULL DEFAULT true,
  protocols    text[] NOT NULL DEFAULT '{}' CHECK (cardinality(protocols) <= 20),
  -- Written without users or groups: every member. Kept apart from the
  -- subjects, so that a policy whose named users all left the organization
  -- (their rows cascade) applies to nobody rather than to everyone.
  everyone     boolean NOT NULL DEFAULT true,
  version      integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX command_policies_name ON command_policies (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('command_policies');

CREATE TABLE command_policy_subjects (
  org_id     uuid NOT NULL,
  policy_id  uuid NOT NULL,
  user_id    uuid,
  group_id   uuid,
  CONSTRAINT command_policy_subjects_one CHECK (num_nonnulls(user_id, group_id) = 1),
  FOREIGN KEY (org_id, policy_id) REFERENCES command_policies (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, user_id) REFERENCES org_members (org_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id)
);
CREATE UNIQUE INDEX command_policy_subjects_unique ON command_policy_subjects (org_id, policy_id, coalesce(user_id, group_id));
SELECT bastionos_enable_tenant_rls('command_policy_subjects');

-- A node named by a command policy cannot be deleted (RESTRICT), as for
-- access policies: deleting it would widen or narrow the policy silently.
CREATE TABLE command_policy_targets (
  org_id      uuid NOT NULL,
  policy_id   uuid NOT NULL,
  node_id     uuid,
  asset_id    uuid,
  account_id  uuid,
  CONSTRAINT command_policy_targets_one CHECK (num_nonnulls(node_id, asset_id, account_id) = 1),
  FOREIGN KEY (org_id, policy_id) REFERENCES command_policies (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, node_id) REFERENCES nodes (org_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id),
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id)
);
CREATE UNIQUE INDEX command_policy_targets_unique ON command_policy_targets (org_id, policy_id, coalesce(node_id, asset_id, account_id));
CREATE INDEX command_policy_targets_node ON command_policy_targets (org_id, node_id) WHERE node_id IS NOT NULL;
CREATE INDEX command_policy_targets_asset ON command_policy_targets (org_id, asset_id) WHERE asset_id IS NOT NULL;
CREATE INDEX command_policy_targets_account ON command_policy_targets (org_id, account_id) WHERE account_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('command_policy_targets');

GRANT SELECT, DELETE ON command_policies, command_policy_subjects, command_policy_targets TO bastionos_app;
GRANT INSERT (id, org_id, name, description, status, priority, action, match, patterns, ignore_case, protocols, everyone)
  ON command_policies TO bastionos_app;
GRANT UPDATE (name, description, status, priority, action, match, patterns, ignore_case, protocols, everyone, version, updated_at)
  ON command_policies TO bastionos_app;
GRANT INSERT ON command_policy_subjects, command_policy_targets TO bastionos_app;

-- What a policy said about a recorded command.
ALTER TABLE commands
  ADD COLUMN policy_id uuid,
  ADD COLUMN policy_name text CHECK (length(policy_name) <= 128),
  ADD COLUMN policy_version integer CHECK (policy_version >= 1),
  ADD COLUMN policy_action text CHECK (policy_action IN ('allow', 'deny', 'alert')),
  ADD CONSTRAINT commands_policy CHECK (
    (policy_id IS NULL) = (policy_action IS NULL) AND (policy_id IS NULL) = (policy_version IS NULL)
    AND (policy_id IS NULL) = (policy_name IS NULL)),
  -- A refused command never ran: it has no exit status.
  ADD CONSTRAINT commands_denied_no_exit CHECK (policy_action IS DISTINCT FROM 'deny' OR exit_status IS NULL);
CREATE INDEX commands_policy_action ON commands (org_id, policy_action, recorded_at) WHERE policy_action IN ('deny', 'alert');
GRANT INSERT (policy_id, policy_name, policy_version, policy_action) ON commands TO bastionos_app;
