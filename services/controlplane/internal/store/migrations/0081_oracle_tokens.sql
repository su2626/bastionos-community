-- 0081: connection tokens of Oracle's thin clients (ADR-0110).
--
-- An Oracle client names no user the gateway can route with before it
-- signs in, and checks its password with O5LOGON, which the gateway
-- answers as a server. So an Oracle token has:
-- * a route, the service name the client connects to:
--   bastion_<organization><random>, unique;
-- * the service name of the database on the asset (FREEPDB1, ORCL…);
-- * the 12C verifier of the token (salt and key), with which the gateway
--   checks the client's sign-in. It is worth the token for O5LOGON only,
--   and is forgotten with the token.

ALTER TABLE database_tokens
  ADD COLUMN oracle_route text UNIQUE CHECK (oracle_route ~ '^bastion_[a-z2-7]{42}$'),
  ADD COLUMN oracle_service text CHECK (length(oracle_service) BETWEEN 1 AND 128),
  ADD COLUMN oracle_verifier_salt bytea CHECK (length(oracle_verifier_salt) = 16),
  ADD COLUMN oracle_verifier_key bytea CHECK (length(oracle_verifier_key) = 32),
  ADD CONSTRAINT database_tokens_oracle CHECK (
    (oracle_route IS NULL AND oracle_service IS NULL AND oracle_verifier_salt IS NULL AND oracle_verifier_key IS NULL) OR
    (oracle_route IS NOT NULL AND oracle_service IS NOT NULL AND oracle_verifier_salt IS NOT NULL AND oracle_verifier_key IS NOT NULL));
