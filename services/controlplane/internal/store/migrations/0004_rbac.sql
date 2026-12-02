-- 0004: administrative role bindings (EP-AUTHZ-01, ADR-0006, ADR-0020) and
-- Idempotency-Key records.
--
-- A binding grants one built-in role, in one organization, to a member or
-- to a group of that organization. Roles and their permissions are defined
-- in code (package authz), so an upgrade can add permissions to a role
-- without a data migration; the database only constrains role names.
-- Composite foreign keys keep subjects inside the binding's organization;
-- removing a member from the organization removes their bindings.

CREATE TABLE role_bindings (
  id         uuid PRIMARY KEY,
  org_id     uuid NOT NULL REFERENCES organizations(id),
  role       text NOT NULL CHECK (role IN ('org_admin', 'org_auditor')),
  user_id    uuid,
  group_id   uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid REFERENCES users(id),
  UNIQUE (org_id, id),
  CONSTRAINT role_bindings_one_subject CHECK ((user_id IS NULL) <> (group_id IS NULL)),
  FOREIGN KEY (org_id, user_id) REFERENCES org_members (org_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id)
);
CREATE UNIQUE INDEX role_bindings_user ON role_bindings (org_id, role, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX role_bindings_group ON role_bindings (org_id, role, group_id) WHERE group_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('role_bindings');

GRANT SELECT, DELETE ON role_bindings TO bastionos_app;
GRANT INSERT (id, org_id, role, user_id, group_id, created_at, created_by) ON role_bindings TO bastionos_app;

-- Idempotency-Key replay records (ADR-0017): a creating POST retried with
-- the same key by the same user returns the first response instead of
-- acting twice. Records are global (keyed by user) and expire after 24 h.
CREATE TABLE idempotency_records (
  user_id      uuid NOT NULL REFERENCES users(id),
  operation    text NOT NULL CHECK (length(operation) <= 100),
  key          text NOT NULL CHECK (length(key) BETWEEN 8 AND 128),
  request_hash bytea NOT NULL CHECK (length(request_hash) = 32),
  status       integer NOT NULL CHECK (status BETWEEN 200 AND 599),
  body         bytea NOT NULL CHECK (length(body) <= 1048576),
  location     text CHECK (length(location) <= 2048),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, operation, key)
);
CREATE INDEX idempotency_records_created ON idempotency_records (created_at);
GRANT SELECT, INSERT, DELETE ON idempotency_records TO bastionos_app;
