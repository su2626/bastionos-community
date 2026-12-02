-- 0029: connection tokens for native database clients (ADR-0032,
-- docs/features/DATABASE-GATEWAY.md).
--
-- A database client (psql, DBeaver…) gives a token as its password to the
-- database gateway. The console issues it to a signed-in user for one
-- account; it may be used for many connections until it expires (1 to 24
-- hours) or is revoked, and each connection is decided again. Only the
-- SHA-256 of the token's random part is stored. Expired and revoked tokens
-- are deleted by the application a day later, and an account's tokens
-- with the account.

CREATE TABLE database_tokens (
  id          uuid PRIMARY KEY,
  token_hash  bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  org_id      uuid NOT NULL REFERENCES organizations(id),
  user_id     uuid NOT NULL REFERENCES users(id),
  account_id  uuid NOT NULL,
  created_at  timestamptz NOT NULL,
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz,
  last_used_at timestamptz,
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id),
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours')
);
CREATE INDEX database_tokens_user ON database_tokens (org_id, user_id, expires_at);
SELECT bastionos_enable_tenant_rls('database_tokens');

GRANT SELECT, INSERT, DELETE ON database_tokens TO bastionos_app;
GRANT UPDATE (revoked_at, last_used_at) ON database_tokens TO bastionos_app;

-- Statements a database client sends (the text of Query and Parse
-- messages) are command records with source `sql`.
ALTER TABLE commands DROP CONSTRAINT commands_source_check;
ALTER TABLE commands ADD CONSTRAINT commands_source_check CHECK (source IN ('exec', 'terminal', 'sql'));
