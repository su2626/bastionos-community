-- 0097: RDP certificate checks chosen per asset, and the clipboard and
-- exchange drive of native RDP clients (ADR-0135).
--
-- rdp_certificate_check says how the SSH gateway's view of an asset's RDP
-- certificate is checked:
--   first_use  the first certificate seen is trusted, then only it
--              (ADR-0083, the default);
--   pinned     only the fingerprint an administrator set in
--              rdp_certificate; none set refuses every desktop;
--   authority  a chain to rdp_certificate_ca (PEM), or to the control
--              plane's system authorities when it is NULL, for the name
--              rdp_certificate_name, or the host of the asset's address
--              when it is NULL. rdp_certificate then follows the server's
--              renewed certificates.

ALTER TABLE assets ADD COLUMN rdp_certificate_check text NOT NULL DEFAULT 'first_use'
  CHECK (rdp_certificate_check IN ('first_use', 'pinned', 'authority'));
ALTER TABLE assets ADD COLUMN rdp_certificate_ca text
  CHECK (rdp_certificate_ca IS NULL OR octet_length(rdp_certificate_ca) BETWEEN 1 AND 65536);
ALTER TABLE assets ADD COLUMN rdp_certificate_name text
  CHECK (rdp_certificate_name IS NULL OR length(rdp_certificate_name) BETWEEN 1 AND 253);

GRANT UPDATE (rdp_certificate_check, rdp_certificate_ca, rdp_certificate_name) ON assets TO bastionos_app;

-- Text that crossed the clipboard of a native RDP client: paste (to the
-- desktop), copy (to the user's computer), with its size and SHA-256,
-- never the text. Files of the exchange drive are uploads and downloads
-- with their SHA-256 too.
ALTER TABLE file_transfers DROP CONSTRAINT file_transfers_operation_check;
ALTER TABLE file_transfers ADD CONSTRAINT file_transfers_operation_check CHECK (
  operation IN ('download', 'upload', 'remove', 'rename', 'mkdir', 'rmdir', 'setstat', 'symlink', 'link', 'export',
                'paste', 'copy'));
