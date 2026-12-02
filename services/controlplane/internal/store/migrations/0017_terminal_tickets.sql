-- 0017: terminal tickets (EP-SSH-02, ADR-0026,
-- docs/features/SSH-WEB-TERMINAL.md).
--
-- A ticket lets the browser open a terminal through the SSH gateway: the
-- console asks for one for an account, the gateway redeems it once within
-- 30 seconds, and the connection is decided then for the session that
-- asked. Only the SHA-256 of the ticket's random part is stored. Used and
-- expired tickets are of no use: the application deletes them after an
-- hour.

CREATE TABLE terminal_tickets (
  token_hash     bytea PRIMARY KEY CHECK (length(token_hash) = 32),
  org_id         uuid NOT NULL REFERENCES organizations(id),
  session_id     uuid NOT NULL REFERENCES sessions(id),
  user_id        uuid NOT NULL REFERENCES users(id),
  account_id     uuid NOT NULL,
  client_address text NOT NULL DEFAULT '' CHECK (length(client_address) <= 64),
  created_at     timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL,
  used_at        timestamptz,
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id),
  CHECK (expires_at > created_at)
);
CREATE INDEX terminal_tickets_expiry ON terminal_tickets (org_id, expires_at);
SELECT bastionos_enable_tenant_rls('terminal_tickets');

GRANT SELECT, INSERT, DELETE ON terminal_tickets TO bastionos_app;
GRANT UPDATE (used_at) ON terminal_tickets TO bastionos_app;
