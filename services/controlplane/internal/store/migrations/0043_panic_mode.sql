-- 0043: panic mode (ADR-0027, ADR-0046).
--
-- panic_freezes holds the targeted freezes of an organization: the whole
-- organization, one member, or one asset. A freeze is active until lifted.
-- panic_installation_freezes holds the full freezes, installation-wide
-- (no organization: it is read in every scope).
--
-- The lift quorum of the full freeze: panic_quorum is the current
-- configuration (one row per generation, the newest is current),
-- panic_holders its key holders, each with the SHA-256 of the key they
-- generated (never the key). panic_presentations records which holders
-- presented a valid key for a lift or a rekey in progress; never the key.
-- panic_proposals is a change of holders or threshold waiting for the
-- current quorum.

CREATE TABLE panic_freezes (
  id           uuid PRIMARY KEY,
  org_id       uuid NOT NULL REFERENCES organizations(id),
  scope        text NOT NULL CHECK (scope IN ('organization', 'user', 'asset')),
  user_id      uuid REFERENCES users(id),
  asset_id     uuid,
  reason       text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 500 AND reason !~ '[[:cntrl:]]'),
  created_by   uuid REFERENCES users(id),
  created_at   timestamptz NOT NULL,
  lifted_at    timestamptz,
  lifted_by    uuid REFERENCES users(id),
  lift_reason  text CHECK (lift_reason IS NULL OR (length(btrim(lift_reason)) BETWEEN 1 AND 500 AND lift_reason !~ '[[:cntrl:]]')),
  UNIQUE (org_id, id),
  CHECK ((scope = 'user') = (user_id IS NOT NULL)),
  CHECK ((scope = 'asset') = (asset_id IS NOT NULL)),
  CHECK ((lifted_at IS NULL) = (lift_reason IS NULL))
);
CREATE INDEX panic_freezes_active ON panic_freezes (org_id) WHERE lifted_at IS NULL;
SELECT bastionos_enable_tenant_rls('panic_freezes');

GRANT SELECT ON panic_freezes TO bastionos_app;
GRANT INSERT (id, org_id, scope, user_id, asset_id, reason, created_by, created_at) ON panic_freezes TO bastionos_app;
GRANT UPDATE (lifted_at, lifted_by, lift_reason) ON panic_freezes TO bastionos_app;

CREATE TABLE panic_installation_freezes (
  id           uuid PRIMARY KEY,
  reason       text NOT NULL CHECK (length(btrim(reason)) BETWEEN 1 AND 500 AND reason !~ '[[:cntrl:]]'),
  created_by   uuid REFERENCES users(id),
  created_at   timestamptz NOT NULL,
  lifted_at    timestamptz,
  lift_method  text CHECK (lift_method IN ('quorum', 'break_glass')),
  lift_reason  text CHECK (lift_reason IS NULL OR (length(btrim(lift_reason)) BETWEEN 1 AND 500 AND lift_reason !~ '[[:cntrl:]]')),
  CHECK ((lifted_at IS NULL) = (lift_method IS NULL))
);
-- At most one full freeze at a time.
CREATE UNIQUE INDEX panic_installation_freezes_active ON panic_installation_freezes ((true)) WHERE lifted_at IS NULL;

GRANT SELECT ON panic_installation_freezes TO bastionos_app;
GRANT INSERT (id, reason, created_by, created_at) ON panic_installation_freezes TO bastionos_app;
GRANT UPDATE (lifted_at, lift_method, lift_reason) ON panic_installation_freezes TO bastionos_app;

CREATE TABLE panic_quorum (
  generation     integer PRIMARY KEY CHECK (generation > 0),
  threshold      integer NOT NULL CHECK (threshold BETWEEN 2 AND 10),
  configured_by  uuid REFERENCES users(id),
  configured_at  timestamptz NOT NULL
);
GRANT SELECT, INSERT ON panic_quorum TO bastionos_app;

CREATE TABLE panic_holders (
  generation      integer NOT NULL REFERENCES panic_quorum(generation),
  user_id         uuid NOT NULL REFERENCES users(id),
  key_hash        bytea CHECK (key_hash IS NULL OR length(key_hash) = 32),
  key_created_at  timestamptz,
  PRIMARY KEY (generation, user_id),
  CHECK ((key_hash IS NULL) = (key_created_at IS NULL))
);
CREATE UNIQUE INDEX panic_holders_key ON panic_holders (key_hash) WHERE key_hash IS NOT NULL;
GRANT SELECT, INSERT ON panic_holders TO bastionos_app;
GRANT UPDATE (key_hash, key_created_at) ON panic_holders TO bastionos_app;

CREATE TABLE panic_proposals (
  id            uuid PRIMARY KEY,
  generation    integer NOT NULL REFERENCES panic_quorum(generation),
  threshold     integer NOT NULL CHECK (threshold BETWEEN 2 AND 10),
  holders       uuid[] NOT NULL CHECK (cardinality(holders) BETWEEN 2 AND 10),
  proposed_by   uuid REFERENCES users(id),
  proposed_at   timestamptz NOT NULL,
  closed_at     timestamptz,
  outcome       text CHECK (outcome IN ('applied', 'withdrawn', 'superseded')),
  CHECK ((closed_at IS NULL) = (outcome IS NULL))
);
CREATE UNIQUE INDEX panic_proposals_open ON panic_proposals ((true)) WHERE closed_at IS NULL;
GRANT SELECT, INSERT ON panic_proposals TO bastionos_app;
GRANT UPDATE (closed_at, outcome) ON panic_proposals TO bastionos_app;

-- subject is the full freeze being lifted, or the proposal being applied.
CREATE TABLE panic_presentations (
  purpose       text NOT NULL CHECK (purpose IN ('lift', 'rekey')),
  subject       uuid NOT NULL,
  generation    integer NOT NULL REFERENCES panic_quorum(generation),
  user_id       uuid NOT NULL REFERENCES users(id),
  presented_at  timestamptz NOT NULL,
  PRIMARY KEY (purpose, subject, user_id)
);
GRANT SELECT, INSERT, DELETE ON panic_presentations TO bastionos_app;

-- Incident responder (ADR-0046).
ALTER TABLE role_bindings DROP CONSTRAINT role_bindings_role_check;
ALTER TABLE role_bindings ADD CONSTRAINT role_bindings_role_check
  CHECK (role IN ('org_admin', 'org_auditor', 'org_operator', 'org_access_manager', 'org_supervisor', 'org_responder'));
