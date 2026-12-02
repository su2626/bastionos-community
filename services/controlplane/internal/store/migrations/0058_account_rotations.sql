-- 0058: manual password rotation (ADR-0070, docs/features/PASSWORD-ROTATION.md).
--
-- An administrator rotates the password of an account: the control plane
-- writes a new password to OpenBao as a pending version (secret_ref still
-- names the current one), and hands a terminal ticket of mode `rotate` to
-- the console. The SSH gateway that redeems it signs in with the current
-- password, changes it on the target to the pending one, checks that the
-- new one signs in, and reports. Only then does secret_ref name the new
-- version. A rotation whose outcome is unknown (the target may or may not
-- have changed it) stays `uncertain`, its pending version kept, until an
-- administrator says which password the target holds.

CREATE TABLE account_rotations (
  id               uuid PRIMARY KEY,
  org_id           uuid NOT NULL REFERENCES organizations(id),
  account_id       uuid NOT NULL,
  requested_by     uuid NOT NULL REFERENCES users(id),
  -- pending: written, its ticket not redeemed yet; running: a gateway is
  -- changing it; succeeded, failed: the target holds the new, the old
  -- password; uncertain: not known; superseded: the secret was replaced
  -- or removed while it was uncertain.
  status           text NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'uncertain', 'superseded')),
  -- The OpenBao version written for the new password, at the account's
  -- own path.
  pending_version  integer NOT NULL CHECK (pending_version >= 1),
  -- The connection the gateway opened for it, once its ticket is redeemed.
  connection_id    uuid,
  reason           text CHECK (length(reason) <= 64),
  created_at       timestamptz NOT NULL,
  started_at       timestamptz,
  ended_at         timestamptz,
  -- Who said which password an uncertain rotation left (resolved), or
  -- replaced the secret meanwhile (superseded).
  resolved_by      uuid REFERENCES users(id),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id) ON DELETE CASCADE,
  CHECK ((status IN ('pending')) = (started_at IS NULL)),
  CHECK ((status IN ('pending', 'running', 'uncertain')) = (ended_at IS NULL))
);
-- One rotation at a time per account.
CREATE UNIQUE INDEX account_rotations_open ON account_rotations (org_id, account_id)
  WHERE status IN ('pending', 'running', 'uncertain');
CREATE INDEX account_rotations_account ON account_rotations (org_id, account_id, created_at DESC, id DESC);
CREATE INDEX account_rotations_connection ON account_rotations (org_id, connection_id) WHERE connection_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('account_rotations');

-- A ticket of mode rotate opens one rotation.
ALTER TABLE terminal_tickets DROP CONSTRAINT terminal_tickets_mode_check;
ALTER TABLE terminal_tickets
  ADD CONSTRAINT terminal_tickets_mode_check CHECK (mode IN ('ssh', 'sftp', 'exec', 'rdp', 'vnc', 'rotate')),
  ADD COLUMN rotation_id uuid,
  ADD CONSTRAINT terminal_tickets_rotation CHECK ((mode = 'rotate') = (rotation_id IS NOT NULL)),
  ADD FOREIGN KEY (org_id, rotation_id) REFERENCES account_rotations (org_id, id) ON DELETE CASCADE;

GRANT SELECT, INSERT ON account_rotations TO bastionos_app;
GRANT UPDATE (status, connection_id, reason, started_at, ended_at, resolved_by) ON account_rotations TO bastionos_app;
