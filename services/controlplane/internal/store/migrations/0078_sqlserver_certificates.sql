-- 0078: the certificate of an asset's SQL Server (ADR-0105). Without
-- BASTION_DB_SERVER_TLS=verify-full the database gateway did not check it,
-- yet the account's password crosses in LOGIN7 inside that TLS. The first
-- certificate seen is trusted and later ones must match, as
-- assets.rdp_certificate (0068) is for RDP. Same form: the SHA-256 of the
-- DER certificate, lowercase hex pairs separated by colons.

ALTER TABLE assets ADD COLUMN sqlserver_certificate text
  CHECK (sqlserver_certificate IS NULL OR sqlserver_certificate ~ '^([0-9a-f]{2}:){31}[0-9a-f]{2}$');

GRANT UPDATE (sqlserver_certificate) ON assets TO bastionos_app;
