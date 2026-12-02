-- 0031: ad hoc commands (ADR-0035, docs/features/ADHOC-COMMANDS.md).
--
-- A run is one command a user sends to several SSH accounts at once from
-- the console. Each target is decided when the run is created (refused
-- targets keep why), then opened as an ordinary connection through a
-- terminal ticket of mode `exec`, whose command is the run's: the gateway
-- runs what the run says, never what the browser sends. The command is
-- stored with common secrets redacted; the connection's command record and
-- recording are the reference.

CREATE TABLE adhoc_runs (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES organizations(id),
  user_id     uuid NOT NULL REFERENCES users(id),
  session_id  uuid NOT NULL REFERENCES sessions(id),
  -- What the gateways run; never shown (see command_shown).
  command       text NOT NULL CHECK (length(command) BETWEEN 1 AND 4096),
  command_shown text NOT NULL CHECK (length(command_shown) BETWEEN 1 AND 4096),
  redacted    boolean NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL,
  UNIQUE (org_id, id)
);
CREATE INDEX adhoc_runs_recent ON adhoc_runs (org_id, created_at DESC, id DESC);
CREATE INDEX adhoc_runs_user ON adhoc_runs (org_id, user_id, created_at DESC, id DESC);
SELECT bastionos_enable_tenant_rls('adhoc_runs');

CREATE TABLE adhoc_run_targets (
  org_id         uuid NOT NULL,
  run_id         uuid NOT NULL,
  position       integer NOT NULL CHECK (position >= 0),
  account_id     uuid NOT NULL,
  asset_name     text NOT NULL,
  username       text NOT NULL,
  -- Why the target was refused when the run was created, if it was:
  -- access_denied, action_not_allowed, command_policy.
  refused        text CHECK (refused IN ('access_denied', 'action_not_allowed', 'command_policy')),
  policy_name    text CHECK (length(policy_name) <= 128),
  -- When a ticket of the target was redeemed: one only, so that the
  -- command runs once on each target.
  claimed_at     timestamptz,
  -- The connection opened for the target, once its ticket is redeemed.
  connection_id  uuid,
  PRIMARY KEY (org_id, run_id, account_id),
  UNIQUE (org_id, run_id, position),
  FOREIGN KEY (org_id, run_id) REFERENCES adhoc_runs (org_id, id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id) ON DELETE CASCADE,
  CHECK (refused IS NULL OR connection_id IS NULL),
  CHECK (connection_id IS NULL OR claimed_at IS NOT NULL),
  CHECK ((refused = 'command_policy') = (policy_name IS NOT NULL))
);
SELECT bastionos_enable_tenant_rls('adhoc_run_targets');

-- A ticket of mode exec belongs to a target of a run.
ALTER TABLE terminal_tickets DROP CONSTRAINT IF EXISTS terminal_tickets_mode_check;
ALTER TABLE terminal_tickets
  ADD CONSTRAINT terminal_tickets_mode_check CHECK (mode IN ('ssh', 'sftp', 'exec')),
  ADD COLUMN adhoc_run_id uuid,
  ADD CONSTRAINT terminal_tickets_adhoc CHECK ((mode = 'exec') = (adhoc_run_id IS NOT NULL)),
  ADD FOREIGN KEY (org_id, adhoc_run_id, account_id) REFERENCES adhoc_run_targets (org_id, run_id, account_id) ON DELETE CASCADE;

GRANT SELECT, INSERT ON adhoc_runs, adhoc_run_targets TO bastionos_app;
GRANT UPDATE (claimed_at, connection_id, refused) ON adhoc_run_targets TO bastionos_app;
