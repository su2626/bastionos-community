-- 0108: what the rules lacked next to other bastions (ADR-0160).
--
-- * Attribute filters: a rule may name its users, and its targets, by
--   attributes instead of by name (username, e-mail, group…; name,
--   address, platform, tag, node…). A filter is a JSON array of
--   conditions [{attr, op, values}] that must all hold; '[]' is no filter.
--   The conditions are checked in code (package access), the database
--   checks only that it is an array of at most 10.
-- * Address ranges (a.b.c.d-e.f.g.h) next to the networks.
-- * Schedules drawn on a grid of hours can hold more windows: 84.
-- * Sign-in rules: a "notify" action lets the sign-in through and tells
--   the rule's reviewers (a sign_in_reviews row in status "notified").
-- * Access policies: every user, every asset, accounts by name, and a
--   priority; only the policies of the best priority that match decide.
-- * Masking policies: the text a redacted value shows, attribute filters
--   and accounts by name.
-- * Clipboard policies: who may copy from or paste to a remote desktop,
--   and how much, per user, asset and account.

-- Sign-in rules.
ALTER TABLE sign_in_rules
  ADD COLUMN user_filter jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(user_filter) = 'array' AND jsonb_array_length(user_filter) <= 10),
  ADD COLUMN source_ranges text[] NOT NULL DEFAULT '{}' CHECK (cardinality(source_ranges) <= 50),
  DROP CONSTRAINT sign_in_rules_check,
  ADD CONSTRAINT sign_in_rules_subjects CHECK (
    all_users OR cardinality(users) + cardinality(groups) > 0 OR jsonb_array_length(user_filter) > 0),
  DROP CONSTRAINT sign_in_rules_action_check,
  ADD CONSTRAINT sign_in_rules_action_check CHECK (action IN ('allow', 'deny', 'review', 'notify')),
  DROP CONSTRAINT sign_in_rules_check1,
  ADD CONSTRAINT sign_in_rules_reviewers CHECK ((action IN ('review', 'notify')) = (cardinality(reviewers) > 0)),
  DROP CONSTRAINT sign_in_rules_schedule_check,
  ADD CONSTRAINT sign_in_rules_schedule_check CHECK (jsonb_typeof(schedule) = 'array' AND jsonb_array_length(schedule) <= 84);
GRANT INSERT (user_filter, source_ranges), UPDATE (user_filter, source_ranges) ON sign_in_rules TO bastionos_app;

ALTER TABLE sign_in_reviews
  DROP CONSTRAINT sign_in_reviews_status_check,
  ADD CONSTRAINT sign_in_reviews_status_check CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'notified'));
-- A notice is written decided: it waits for nobody.
GRANT INSERT (status, decided_at) ON sign_in_reviews TO bastionos_app;

-- Access policies.
ALTER TABLE access_policies
  ADD COLUMN priority integer NOT NULL DEFAULT 50 CHECK (priority BETWEEN 1 AND 1000),
  ADD COLUMN all_users boolean NOT NULL DEFAULT false,
  ADD COLUMN user_filter jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(user_filter) = 'array' AND jsonb_array_length(user_filter) <= 10),
  ADD COLUMN all_assets boolean NOT NULL DEFAULT false,
  ADD COLUMN asset_filter jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(asset_filter) = 'array' AND jsonb_array_length(asset_filter) <= 10),
  -- Empty: every account of the targets; else only accounts so named.
  ADD COLUMN account_names text[] NOT NULL DEFAULT '{}' CHECK (cardinality(account_names) <= 50),
  ADD COLUMN source_ranges text[] NOT NULL DEFAULT '{}' CHECK (cardinality(source_ranges) <= 50),
  -- One way to name the users, one way to name the targets.
  ADD CONSTRAINT access_policies_subject_forms CHECK (NOT (all_users AND jsonb_array_length(user_filter) > 0)),
  ADD CONSTRAINT access_policies_target_forms CHECK (NOT (all_assets AND jsonb_array_length(asset_filter) > 0)),
  DROP CONSTRAINT access_policies_schedule_check,
  ADD CONSTRAINT access_policies_schedule_check CHECK (jsonb_typeof(schedule) = 'array' AND jsonb_array_length(schedule) <= 84);
CREATE INDEX access_policies_broad ON access_policies (org_id)
  WHERE all_users OR all_assets OR user_filter <> '[]' OR asset_filter <> '[]';
GRANT INSERT (priority, all_users, user_filter, all_assets, asset_filter, account_names, source_ranges),
  UPDATE (priority, all_users, user_filter, all_assets, asset_filter, account_names, source_ranges) ON access_policies TO bastionos_app;

-- Masking policies.
ALTER TABLE masking_policies
  ADD COLUMN mask_text text NOT NULL DEFAULT '******' CHECK (mask_text ~ '^[^[:cntrl:]]{1,32}$'),
  ADD COLUMN user_filter jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(user_filter) = 'array' AND jsonb_array_length(user_filter) <= 10),
  ADD COLUMN asset_filter jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(asset_filter) = 'array' AND jsonb_array_length(asset_filter) <= 10),
  ADD COLUMN account_names text[] NOT NULL DEFAULT '{}' CHECK (cardinality(account_names) <= 50);
GRANT INSERT (mask_text, user_filter, asset_filter, account_names),
  UPDATE (mask_text, user_filter, asset_filter, account_names) ON masking_policies TO bastionos_app;

-- Clipboard policies. Tried by priority (lowest first), then name: for
-- each operation (copy: from the desktop to the user; paste: from the
-- user to the desktop), the first active policy that matches and names it
-- allows or refuses it, within its limits. An operation no policy names
-- follows the actions of the access (download, upload). Subjects and
-- targets as for masking policies: none named is everyone, every account.
CREATE TABLE clipboard_policies (
  id            uuid PRIMARY KEY,
  org_id        uuid NOT NULL REFERENCES organizations(id),
  name          text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,128}$' AND name = btrim(name)),
  description   text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  status        text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  priority      integer NOT NULL CHECK (priority BETWEEN 1 AND 1000),
  everyone      boolean NOT NULL DEFAULT true,
  user_filter   jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(user_filter) = 'array' AND jsonb_array_length(user_filter) <= 10),
  asset_filter  jsonb NOT NULL DEFAULT '[]'
    CHECK (jsonb_typeof(asset_filter) = 'array' AND jsonb_array_length(asset_filter) <= 10),
  account_names text[] NOT NULL DEFAULT '{}' CHECK (cardinality(account_names) <= 50),
  operations    text[] NOT NULL CHECK (cardinality(operations) BETWEEN 1 AND 2 AND operations <@ '{copy,paste}'::text[]),
  action        text NOT NULL CHECK (action IN ('allow', 'deny')),
  -- 0: the installation's limit (256 KiB of text, 256 MiB per file).
  copy_max_chars     integer NOT NULL DEFAULT 0 CHECK (copy_max_chars BETWEEN 0 AND 262144),
  paste_max_chars    integer NOT NULL DEFAULT 0 CHECK (paste_max_chars BETWEEN 0 AND 262144),
  download_max_bytes bigint NOT NULL DEFAULT 0 CHECK (download_max_bytes BETWEEN 0 AND 268435456),
  upload_max_bytes   bigint NOT NULL DEFAULT 0 CHECK (upload_max_bytes BETWEEN 0 AND 268435456),
  version       integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX clipboard_policies_name ON clipboard_policies (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('clipboard_policies');

CREATE TABLE clipboard_policy_subjects (
  org_id     uuid NOT NULL,
  policy_id  uuid NOT NULL,
  user_id    uuid,
  group_id   uuid,
  CONSTRAINT clipboard_policy_subjects_one CHECK (num_nonnulls(user_id, group_id) = 1),
  FOREIGN KEY (org_id, policy_id) REFERENCES clipboard_policies (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, user_id) REFERENCES org_members (org_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id)
);
CREATE UNIQUE INDEX clipboard_policy_subjects_unique ON clipboard_policy_subjects (org_id, policy_id, coalesce(user_id, group_id));
SELECT bastionos_enable_tenant_rls('clipboard_policy_subjects');

CREATE TABLE clipboard_policy_targets (
  org_id      uuid NOT NULL,
  policy_id   uuid NOT NULL,
  node_id     uuid,
  asset_id    uuid,
  account_id  uuid,
  CONSTRAINT clipboard_policy_targets_one CHECK (num_nonnulls(node_id, asset_id, account_id) = 1),
  FOREIGN KEY (org_id, policy_id) REFERENCES clipboard_policies (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, node_id) REFERENCES nodes (org_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id),
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id)
);
CREATE UNIQUE INDEX clipboard_policy_targets_unique ON clipboard_policy_targets (org_id, policy_id, coalesce(node_id, asset_id, account_id));
CREATE INDEX clipboard_policy_targets_node ON clipboard_policy_targets (org_id, node_id) WHERE node_id IS NOT NULL;
CREATE INDEX clipboard_policy_targets_asset ON clipboard_policy_targets (org_id, asset_id) WHERE asset_id IS NOT NULL;
CREATE INDEX clipboard_policy_targets_account ON clipboard_policy_targets (org_id, account_id) WHERE account_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('clipboard_policy_targets');

GRANT SELECT, DELETE ON clipboard_policies, clipboard_policy_subjects, clipboard_policy_targets TO bastionos_app;
GRANT INSERT (id, org_id, name, description, status, priority, everyone, user_filter, asset_filter, account_names, operations, action,
  copy_max_chars, paste_max_chars, download_max_bytes, upload_max_bytes) ON clipboard_policies TO bastionos_app;
GRANT UPDATE (name, description, status, priority, everyone, user_filter, asset_filter, account_names, operations, action,
  copy_max_chars, paste_max_chars, download_max_bytes, upload_max_bytes, version, updated_at) ON clipboard_policies TO bastionos_app;
GRANT INSERT ON clipboard_policy_subjects, clipboard_policy_targets TO bastionos_app;
