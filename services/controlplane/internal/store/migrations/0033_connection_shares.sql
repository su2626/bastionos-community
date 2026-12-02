-- 0033: session sharing (ADR-0037).
--
-- The user of an open SSH connection invites another member of the
-- organization to see it, as an observer, or to type in it once the
-- owner grants control. An invitation lasts until it expires, is revoked
-- or the connection ends. An invitee joins through a ticket asked for by
-- their console session and redeemed once, within 30 seconds, by the
-- gateway that holds the connection; only the ticket's hash is stored.
-- Commands typed by an invitee keep who typed them (commands.typed_by).

CREATE TABLE connection_shares (
  id             uuid NOT NULL,
  org_id         uuid NOT NULL,
  connection_id  uuid NOT NULL,
  owner_id       uuid NOT NULL REFERENCES users(id),
  user_id        uuid NOT NULL REFERENCES users(id),
  mode           text NOT NULL CHECK (mode IN ('observe', 'control')),
  created_at     timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL,
  revoked_at     timestamptz,
  revoked_by     uuid REFERENCES users(id),
  PRIMARY KEY (org_id, id),
  FOREIGN KEY (org_id, connection_id) REFERENCES connections (org_id, id),
  CHECK (owner_id <> user_id),
  CHECK (expires_at > created_at),
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
-- One invitation in force per invitee and connection.
CREATE UNIQUE INDEX connection_shares_open ON connection_shares (org_id, connection_id, user_id) WHERE revoked_at IS NULL;
CREATE INDEX connection_shares_user ON connection_shares (org_id, user_id, created_at);
SELECT bastionos_enable_tenant_rls('connection_shares');

GRANT SELECT, INSERT ON connection_shares TO bastionos_app;
GRANT UPDATE (mode, revoked_at, revoked_by) ON connection_shares TO bastionos_app;

CREATE TABLE connection_share_joins (
  id             uuid NOT NULL,
  org_id         uuid NOT NULL,
  share_id       uuid NOT NULL,
  connection_id  uuid NOT NULL,
  user_id        uuid NOT NULL REFERENCES users(id),
  session_id     uuid NOT NULL REFERENCES sessions(id),
  token_hash     bytea NOT NULL UNIQUE,
  client_address text NOT NULL DEFAULT '',
  created_at     timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL,
  started_at     timestamptz,
  gateway        text,
  ended_at       timestamptz,
  end_reason     text CHECK (end_reason ~ '^[a-z0-9_]{1,64}$'),
  PRIMARY KEY (org_id, id),
  FOREIGN KEY (org_id, share_id) REFERENCES connection_shares (org_id, id),
  FOREIGN KEY (org_id, connection_id) REFERENCES connections (org_id, id),
  CHECK (ended_at IS NULL OR started_at IS NOT NULL),
  CHECK ((ended_at IS NULL) = (end_reason IS NULL))
);
CREATE INDEX connection_share_joins_share ON connection_share_joins (org_id, share_id, created_at);
SELECT bastionos_enable_tenant_rls('connection_share_joins');

GRANT SELECT, INSERT ON connection_share_joins TO bastionos_app;
GRANT UPDATE (started_at, gateway, ended_at, end_reason) ON connection_share_joins TO bastionos_app;

-- Invitees who typed in a command line, when there were any.
ALTER TABLE commands ADD COLUMN typed_by uuid[] CHECK (typed_by IS NULL OR cardinality(typed_by) BETWEEN 1 AND 16);
