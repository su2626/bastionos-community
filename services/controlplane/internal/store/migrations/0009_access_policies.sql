-- 0009: access policies (EP-AUTHZ-02, ADR-0006,
-- docs/features/ACCESS-POLICIES.md): who may open a session to which
-- account, with which protocols, and under which conditions.
--
-- * A policy is a typed record, not a policy language. Its subjects
--   (users, groups) and targets (nodes, assets, accounts) are rows of their
--   own, referenced through composite (org_id, id) foreign keys, so a
--   policy can never name something of another organization.
-- * Deny wins over allow. Conditions (validity window, weekly schedule,
--   source networks, protocols) only ever narrow what a policy applies to;
--   the evaluator lives in code (package access).
-- * The schedule is a JSON array checked in code ([{days, start, end}]);
--   the database checks only that it is an array.
-- * A node referenced by a policy cannot be deleted (RESTRICT): deleting it
--   silently would weaken a deny. Policies themselves may be deleted.

CREATE TABLE access_policies (
  id           uuid PRIMARY KEY,
  org_id       uuid NOT NULL REFERENCES organizations(id),
  name         text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,128}$' AND name = btrim(name)),
  description  text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  effect       text NOT NULL CHECK (effect IN ('allow', 'deny')),
  status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  protocols    text[] NOT NULL DEFAULT '{}' CHECK (cardinality(protocols) <= 20),
  source_cidrs cidr[] NOT NULL DEFAULT '{}' CHECK (cardinality(source_cidrs) <= 50),
  valid_from   timestamptz,
  valid_until  timestamptz,
  time_zone    text NOT NULL DEFAULT 'UTC' CHECK (length(time_zone) BETWEEN 1 AND 64),
  schedule     jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(schedule) = 'array' AND jsonb_array_length(schedule) <= 28),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  CONSTRAINT access_policies_window CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until)
);
CREATE UNIQUE INDEX access_policies_name ON access_policies (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('access_policies');

CREATE TABLE access_policy_subjects (
  org_id     uuid NOT NULL,
  policy_id  uuid NOT NULL,
  user_id    uuid,
  group_id   uuid,
  CONSTRAINT access_policy_subjects_one CHECK (num_nonnulls(user_id, group_id) = 1),
  FOREIGN KEY (org_id, policy_id) REFERENCES access_policies (org_id, id) ON DELETE CASCADE,
  -- A user who leaves the organization leaves its policies too.
  FOREIGN KEY (org_id, user_id) REFERENCES org_members (org_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id)
);
CREATE UNIQUE INDEX access_policy_subjects_unique ON access_policy_subjects (org_id, policy_id, coalesce(user_id, group_id));
CREATE INDEX access_policy_subjects_user ON access_policy_subjects (org_id, user_id) WHERE user_id IS NOT NULL;
CREATE INDEX access_policy_subjects_group ON access_policy_subjects (org_id, group_id) WHERE group_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('access_policy_subjects');

CREATE TABLE access_policy_targets (
  org_id      uuid NOT NULL,
  policy_id   uuid NOT NULL,
  node_id     uuid,
  asset_id    uuid,
  account_id  uuid,
  CONSTRAINT access_policy_targets_one CHECK (num_nonnulls(node_id, asset_id, account_id) = 1),
  FOREIGN KEY (org_id, policy_id) REFERENCES access_policies (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, node_id) REFERENCES nodes (org_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id),
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id)
);
CREATE UNIQUE INDEX access_policy_targets_unique ON access_policy_targets (org_id, policy_id, coalesce(node_id, asset_id, account_id));
CREATE INDEX access_policy_targets_node ON access_policy_targets (org_id, node_id) WHERE node_id IS NOT NULL;
CREATE INDEX access_policy_targets_asset ON access_policy_targets (org_id, asset_id) WHERE asset_id IS NOT NULL;
CREATE INDEX access_policy_targets_account ON access_policy_targets (org_id, account_id) WHERE account_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('access_policy_targets');

-- Subjects and targets are replaced as a whole when a policy changes.
GRANT SELECT, DELETE ON access_policies, access_policy_subjects, access_policy_targets TO bastionos_app;
GRANT INSERT (id, org_id, name, description, effect, status, protocols, source_cidrs, valid_from, valid_until, time_zone, schedule)
  ON access_policies TO bastionos_app;
GRANT UPDATE (name, description, effect, status, protocols, source_cidrs, valid_from, valid_until, time_zone, schedule, updated_at)
  ON access_policies TO bastionos_app;
GRANT INSERT ON access_policy_subjects, access_policy_targets TO bastionos_app;
