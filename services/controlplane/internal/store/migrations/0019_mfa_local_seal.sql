-- 0019: TOTP seeds sealed by the local key (ADR-0022, amended 2026-11-18).
--
-- Seeds are now sealed by default with AES-256-GCM under a key the
-- operator provides ("local:v1:" ciphertexts); OpenBao Transit ("vault:v")
-- stays possible. Widening the check is expand-only: a previous control
-- plane still writes Transit ciphertexts, which remain accepted.

ALTER TABLE user_totp DROP CONSTRAINT user_totp_seed_ciphertext_check;
ALTER TABLE user_totp ADD CONSTRAINT user_totp_seed_ciphertext_check
  CHECK ((seed_ciphertext LIKE 'vault:v%' OR seed_ciphertext LIKE 'local:v1:%') AND length(seed_ciphertext) <= 1024);
