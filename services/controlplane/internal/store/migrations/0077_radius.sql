-- 0077: RADIUS as the second factor (ADR-0102).
--
-- One row of settings for the whole installation. While enabled (and
-- opened by the license), a user who signs in with a password gives the
-- code of their token, checked by the RADIUS servers in order. The shared
-- secret is sealed like the TOTP seeds (local key or OpenBao Transit);
-- it is never read back by the API.
--
-- A session completed by RADIUS has second_factor 'radius'.

CREATE TABLE radius_settings (
  id                 boolean PRIMARY KEY DEFAULT true CHECK (id),
  enabled            boolean NOT NULL DEFAULT false,
  servers            text[] NOT NULL DEFAULT '{}'
                     CHECK (cardinality(servers) <= 3 AND array_position(servers, NULL) IS NULL),
  secret_ciphertext  text CHECK (secret_ciphertext <> ''),
  nas_identifier     text NOT NULL DEFAULT 'bastionos' CHECK (length(nas_identifier) BETWEEN 1 AND 64),
  timeout_seconds    integer NOT NULL DEFAULT 5 CHECK (timeout_seconds BETWEEN 1 AND 30),
  user_attribute     text NOT NULL DEFAULT 'username' CHECK (user_attribute IN ('username', 'email')),
  updated_by         uuid REFERENCES users(id),
  updated_at         timestamptz,
  CHECK (NOT enabled OR (cardinality(servers) >= 1 AND secret_ciphertext IS NOT NULL))
);
INSERT INTO radius_settings (id) VALUES (true);

GRANT SELECT ON radius_settings TO bastionos_app;
GRANT UPDATE (enabled, servers, secret_ciphertext, nas_identifier, timeout_seconds, user_attribute, updated_by, updated_at)
  ON radius_settings TO bastionos_app;

ALTER TABLE sessions DROP CONSTRAINT sessions_second_factor_check;
ALTER TABLE sessions ADD CONSTRAINT sessions_second_factor_check
  CHECK (second_factor IN ('totp', 'recovery_code', 'webauthn', 'provider', 'terminal', 'radius'));
