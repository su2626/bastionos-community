-- 0101: API tokens (EP-IAM-07, ADR-0141).
--
-- A user creates tokens to call the API without a browser. A token acts as
-- its user, never beyond: what it may do is the user's permissions at the
-- time of the call, narrowed to the token's own list (permissions, empty
-- for a token that keeps all of its user's rights, preset 'full') and, when
-- only_org_id is set, to that organization (named so: the table is global,
-- not a tenant table).
--
-- Like sessions, tokens are global to the installation and the table keeps
-- the SHA-256 of the token, never the token. prefix is the first eight
-- characters after "bos_", shown to tell tokens apart. Nothing is deleted:
-- a token is revoked, and kept for the audit trail.

CREATE TABLE api_tokens (
  id                uuid PRIMARY KEY,
  user_id           uuid NOT NULL REFERENCES users(id),
  name              text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
  prefix            text NOT NULL CHECK (prefix ~ '^[A-Za-z0-9_-]{8}$'),
  token_hash        bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  preset            text NOT NULL CHECK (preset ~ '^[a-z][a-z_]{0,31}$'),
  permissions       text[] NOT NULL DEFAULT '{}' CHECK (cardinality(permissions) <= 128),
  only_org_id       uuid REFERENCES organizations(id),
  created_at        timestamptz NOT NULL,
  expires_at        timestamptz NOT NULL CHECK (expires_at > created_at),
  created_address   text CHECK (length(created_address) <= 64),
  last_used_at      timestamptz,
  last_used_address text CHECK (length(last_used_address) <= 64),
  revoked_at        timestamptz,
  revoked_by        uuid REFERENCES users(id)
);
CREATE INDEX api_tokens_user ON api_tokens (user_id) WHERE revoked_at IS NULL;

GRANT SELECT ON api_tokens TO bastionos_app;
GRANT INSERT (id, user_id, name, prefix, token_hash, preset, permissions, only_org_id, created_at, expires_at, created_address)
  ON api_tokens TO bastionos_app;
GRANT UPDATE (last_used_at, last_used_address, revoked_at, revoked_by) ON api_tokens TO bastionos_app;
