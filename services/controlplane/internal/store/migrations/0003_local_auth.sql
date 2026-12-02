-- 0003: local authentication and browser sessions (EP-IAM-02, ADR-0019).
--
-- Users are global to the installation (ADR-0004), so are their password
-- and their sessions: a session authenticates a user, and each request
-- names the organization it acts in, which authorization checks against
-- the user's memberships.
--
-- * local_credentials holds the Argon2id hash (PHC string) of local
--   passwords; users of identity providers have none.
-- * sessions stores the SHA-256 of the session token, never the token.

CREATE TABLE local_credentials (
  user_id         uuid PRIMARY KEY REFERENCES users(id),
  password_hash   text NOT NULL CHECK (password_hash LIKE '$argon2id$%' AND length(password_hash) <= 512),
  changed_at      timestamptz NOT NULL DEFAULT now(),
  failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  locked_until    timestamptz
);

CREATE TABLE sessions (
  id              uuid PRIMARY KEY,
  user_id         uuid NOT NULL REFERENCES users(id),
  token_hash      bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  csrf_token      text NOT NULL CHECK (length(csrf_token) BETWEEN 32 AND 128),
  created_at      timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now(),
  idle_expires_at timestamptz NOT NULL,
  expires_at      timestamptz NOT NULL,
  revoked_at      timestamptz,
  client_address  text CHECK (length(client_address) <= 64),
  user_agent      text CHECK (length(user_agent) <= 512)
);
CREATE INDEX sessions_user ON sessions (user_id) WHERE revoked_at IS NULL;

-- Nothing is deleted by the application: credentials are replaced,
-- sessions are revoked (and kept for the audit trail until a retention job
-- removes them).
GRANT SELECT ON local_credentials, sessions TO bastionos_app;
GRANT INSERT (user_id, password_hash, changed_at, failed_attempts, locked_until) ON local_credentials TO bastionos_app;
GRANT UPDATE (password_hash, changed_at, failed_attempts, locked_until) ON local_credentials TO bastionos_app;
GRANT INSERT (id, user_id, token_hash, csrf_token, created_at, last_seen_at, idle_expires_at, expires_at, client_address, user_agent) ON sessions TO bastionos_app;
GRANT UPDATE (last_seen_at, idle_expires_at, revoked_at) ON sessions TO bastionos_app;
