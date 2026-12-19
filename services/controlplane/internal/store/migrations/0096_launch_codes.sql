-- 0096: launch codes of the BastionOS client (ADR-0130).
--
-- The console asks for a launch code to open an account in a program of
-- the user's computer (PuTTY, mstsc, DBeaver…). The code travels in a
-- bastionos:// link to the BastionOS client, which redeems it once, within
-- 60 seconds, over HTTPS with the bastion it was configured for; the
-- control plane then issues the native ticket or the database token for
-- the session that asked, deciding the access again. A code holds no
-- secret of the account, and only the SHA-256 of its random part is
-- stored. Used and expired codes are of no use: the application deletes
-- them after an hour.

CREATE TABLE launch_codes (
  token_hash     bytea PRIMARY KEY CHECK (length(token_hash) = 32),
  org_id         uuid NOT NULL REFERENCES organizations(id),
  session_id     uuid NOT NULL REFERENCES sessions(id),
  user_id        uuid NOT NULL REFERENCES users(id),
  account_id     uuid NOT NULL,
  kind           text NOT NULL CHECK (kind IN ('ssh', 'sftp', 'rdp', 'vnc', 'database')),
  client_address text NOT NULL DEFAULT '' CHECK (length(client_address) <= 64),
  created_at     timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL,
  used_at        timestamptz,
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id),
  CHECK (expires_at > created_at)
);
CREATE INDEX launch_codes_expiry ON launch_codes (org_id, expires_at);
SELECT bastionos_enable_tenant_rls('launch_codes');

GRANT SELECT, INSERT, DELETE ON launch_codes TO bastionos_app;
GRANT UPDATE (used_at) ON launch_codes TO bastionos_app;
