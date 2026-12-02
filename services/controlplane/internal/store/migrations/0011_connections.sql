-- 0011: connections through the gateways (EP-SSH-01, ADR-0005,
-- docs/features/SSH-GATEWAY.md).
--
-- * A connection row is written when the control plane allows a gateway to
--   open a session to an account; refused requests are only audited
--   (access.decision). Rows are never deleted: they are the connection
--   history. The gateway that asked (its mTLS identity) is the only one that
--   may move the row on: authorized -> active -> closed | failed.
-- * assets.ssh_host_key is the target's SSH host key, trusted on first use
--   (TOFU) and then required: a different key refuses the connection.
--   Administrators clear it when a host is reinstalled.

CREATE TABLE connections (
  id             uuid PRIMARY KEY,
  org_id         uuid NOT NULL REFERENCES organizations(id),
  user_id        uuid NOT NULL REFERENCES users(id),
  asset_id       uuid NOT NULL,
  account_id     uuid NOT NULL,
  protocol       text NOT NULL CHECK (protocol ~ '^[a-z][a-z0-9]{0,19}$'),
  gateway        text NOT NULL CHECK (length(gateway) BETWEEN 1 AND 255),
  client_address text NOT NULL DEFAULT '' CHECK (length(client_address) <= 64),
  policies       uuid[] NOT NULL DEFAULT '{}',
  status         text NOT NULL DEFAULT 'authorized' CHECK (status IN ('authorized', 'active', 'closed', 'failed')),
  reason         text NOT NULL DEFAULT '' CHECK (reason ~ '^[a-z0-9_]{0,64}$'),
  authorized_at  timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  started_at     timestamptz,
  ended_at       timestamptz,
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id),
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id),
  CONSTRAINT connections_ended CHECK ((status IN ('closed', 'failed')) = (ended_at IS NOT NULL))
);
CREATE INDEX connections_recent ON connections (org_id, authorized_at DESC);
CREATE INDEX connections_user ON connections (org_id, user_id, authorized_at DESC);
SELECT bastionos_enable_tenant_rls('connections');

ALTER TABLE assets ADD COLUMN ssh_host_key text
  CHECK (ssh_host_key IS NULL OR (length(ssh_host_key) BETWEEN 1 AND 8192 AND ssh_host_key !~ '[[:cntrl:]]'));

GRANT SELECT ON connections TO bastionos_app;
GRANT INSERT (id, org_id, user_id, asset_id, account_id, protocol, gateway, client_address, policies, authorized_at, expires_at)
  ON connections TO bastionos_app;
GRANT UPDATE (status, reason, started_at, ended_at) ON connections TO bastionos_app;
GRANT UPDATE (ssh_host_key) ON assets TO bastionos_app;
