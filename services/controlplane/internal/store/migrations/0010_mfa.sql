-- 0010: TOTP second factor (EP-IAM-03, ADR-0022).
--
-- * user_totp holds the user's TOTP seed encrypted by the OpenBao Transit
--   key mfa-seeds: never the seed itself. confirmed_at stays NULL until the
--   user proves the app is set up with a first code; last_step is the last
--   accepted 30-second step, so a code is never accepted twice.
-- * user_recovery_codes holds the SHA-256 of single-use recovery codes.
-- * sessions.mfa_at is when the session's second factor was checked; NULL
--   for a session opened with a password alone.
-- Users are global (ADR-0004), so are these tables: no org_id, no RLS.

CREATE TABLE user_totp (
  user_id         uuid PRIMARY KEY REFERENCES users(id),
  seed_ciphertext text NOT NULL CHECK (seed_ciphertext LIKE 'vault:v%' AND length(seed_ciphertext) <= 1024),
  confirmed_at    timestamptz,
  last_step       bigint NOT NULL DEFAULT 0 CHECK (last_step >= 0),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_recovery_codes (
  user_id    uuid NOT NULL REFERENCES users(id),
  code_hash  bytea NOT NULL CHECK (length(code_hash) = 32),
  created_at timestamptz NOT NULL DEFAULT now(),
  used_at    timestamptz,
  PRIMARY KEY (user_id, code_hash)
);

ALTER TABLE sessions ADD COLUMN mfa_at timestamptz;

GRANT SELECT, DELETE ON user_totp, user_recovery_codes TO bastionos_app;
GRANT INSERT (user_id, seed_ciphertext, confirmed_at, last_step, created_at, updated_at) ON user_totp TO bastionos_app;
GRANT UPDATE (seed_ciphertext, confirmed_at, last_step, updated_at) ON user_totp TO bastionos_app;
GRANT INSERT (user_id, code_hash, created_at) ON user_recovery_codes TO bastionos_app;
GRANT UPDATE (used_at) ON user_recovery_codes TO bastionos_app;
GRANT INSERT (mfa_at) ON sessions TO bastionos_app;
