-- 0055: mutual TLS for audit export destinations (ADR-0050).
--
-- A destination may present a client certificate. The certificate chain
-- is public and kept here, so that the console shows its subject and
-- expiry; its private key is kept in OpenBao, like the other secrets, and
-- client_key_ref names the version in use.

ALTER TABLE audit_destinations
  ADD COLUMN client_cert_pem text NOT NULL DEFAULT '',
  ADD COLUMN client_key_ref text;
