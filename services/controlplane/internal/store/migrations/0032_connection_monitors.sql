-- 0032: live monitoring of connections (ADR-0036).
--
-- An administrator with sessions:monitor watches an open connection live,
-- with a reason. A monitor is asked for by a console session and redeemed
-- once, within 30 seconds, by the gateway that holds the connection; it
-- then lasts until the watcher leaves, the connection ends or the right is
-- withdrawn. Only the ticket's hash is stored.

CREATE TABLE connection_monitors (
  id             uuid NOT NULL,
  org_id         uuid NOT NULL,
  connection_id  uuid NOT NULL,
  user_id        uuid NOT NULL REFERENCES users(id),
  session_id     uuid NOT NULL REFERENCES sessions(id),
  reason         text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
  token_hash     bytea NOT NULL UNIQUE,
  client_address text NOT NULL DEFAULT '',
  created_at     timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL,
  started_at     timestamptz,
  gateway        text,
  ended_at       timestamptz,
  end_reason     text CHECK (end_reason ~ '^[a-z0-9_]{1,64}$'),
  PRIMARY KEY (org_id, id),
  FOREIGN KEY (org_id, connection_id) REFERENCES connections (org_id, id),
  CHECK (ended_at IS NULL OR started_at IS NOT NULL),
  CHECK ((ended_at IS NULL) = (end_reason IS NULL))
);
CREATE INDEX connection_monitors_connection ON connection_monitors (org_id, connection_id, created_at);
SELECT bastionos_enable_tenant_rls('connection_monitors');

GRANT SELECT, INSERT ON connection_monitors TO bastionos_app;
GRANT UPDATE (started_at, gateway, ended_at, end_reason) ON connection_monitors TO bastionos_app;
