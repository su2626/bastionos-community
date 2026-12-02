-- 0068: the certificate of an asset's RDP server (ADR-0083). The SSH
-- gateway reads it on a connection of its own before guacd's, the first
-- one seen is trusted and later ones must match, as assets.ssh_host_key
-- (0011) is for SSH. The SHA-256 fingerprint of the DER certificate, in
-- lowercase hex pairs separated by colons. Administrators clear it when
-- the server's certificate is renewed.

ALTER TABLE assets ADD COLUMN rdp_certificate text
  CHECK (rdp_certificate IS NULL OR rdp_certificate ~ '^([0-9a-f]{2}:){31}[0-9a-f]{2}$');

GRANT UPDATE (rdp_certificate) ON assets TO bastionos_app;
