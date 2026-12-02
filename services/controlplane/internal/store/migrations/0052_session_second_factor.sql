-- 0052: which second factor completed a session (ADR-0062).
--
-- sessions.second_factor says how the session's second factor was checked:
-- a code of the authenticator app ('totp'), a recovery code, a security
-- key ('webauthn'), the identity provider ('provider'), or a code typed in
-- an SSH client through the gateway ('terminal', where no security key
-- can answer). NULL for a session without a checked second factor, and
-- for sessions opened before this migration.
--
-- With BASTION_MFA_REQUIRE_ADMIN_KEYS, an administrator's console session
-- completed with 'totp' may only register a security key; the session
-- that registers one becomes 'webauthn' (it has shown the key), hence the
-- update.

ALTER TABLE sessions ADD COLUMN second_factor text
  CHECK (second_factor IN ('totp', 'recovery_code', 'webauthn', 'provider', 'terminal'));

GRANT INSERT (second_factor), UPDATE (second_factor) ON sessions TO bastionos_app;
