-- 0048: security keys and passkeys as a second factor of the web console
-- (EP-IAM-10, ADR-0056).
--
-- * user_webauthn_credentials: a user's registered keys. `credential` is
--   the verified credential as JSON (public key, flags, signature counter,
--   authenticator); never a private key, which stays in the authenticator.
-- * webauthn_challenges: the challenge of a registration or a sign-in in
--   progress, one per session, short-lived; deleted when used, so a
--   response is accepted once.
-- Users are global (ADR-0004), so are these tables: no org_id, no RLS.

CREATE TABLE user_webauthn_credentials (
  id             uuid PRIMARY KEY,
  user_id        uuid NOT NULL REFERENCES users(id),
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
  credential_id  bytea NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 16 AND 1023),
  credential     bytea NOT NULL CHECK (length(credential) <= 16384),
  created_at     timestamptz NOT NULL,
  last_used_at   timestamptz
);
CREATE INDEX user_webauthn_credentials_user ON user_webauthn_credentials (user_id);

CREATE TABLE webauthn_challenges (
  session_id  uuid PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
  kind        text NOT NULL CHECK (kind IN ('register', 'login')),
  data        bytea NOT NULL CHECK (length(data) <= 16384),
  expires_at  timestamptz NOT NULL
);

GRANT SELECT, INSERT, DELETE ON user_webauthn_credentials, webauthn_challenges TO bastionos_app;
GRANT UPDATE (credential, last_used_at) ON user_webauthn_credentials TO bastionos_app;
GRANT UPDATE (kind, data, expires_at) ON webauthn_challenges TO bastionos_app;
