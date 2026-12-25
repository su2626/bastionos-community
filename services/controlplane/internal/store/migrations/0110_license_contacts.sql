-- 0110: the daily contact of a connected license with the Control Center
-- (ADR-0162).
--
-- One row per license that had a contact or an extension, never deleted, so
-- that removing a license and importing it again does not lift a revocation:
--
-- * answer: the last signed status received, exact bytes, verified again on
--   every read: the date of the contact and a revocation come from what it
--   signs, not from a column.
-- * extension: the last signed grace extension imported.
--
-- installation_license.license_id names the row of the stored license.
-- Like the license, the rows belong to the installation (no org_id) and are
-- replicated with the database: every node of a cluster reads the same.

CREATE TABLE license_contacts (
  license_id text PRIMARY KEY CHECK (length(license_id) BETWEEN 1 AND 128),
  answer     bytea CHECK (length(answer) <= 65536),
  extension  bytea CHECK (length(extension) <= 65536)
);

GRANT SELECT, INSERT ON license_contacts TO bastionos_app;
GRANT UPDATE (answer, extension) ON license_contacts TO bastionos_app;

ALTER TABLE installation_license ADD COLUMN license_id text;
GRANT UPDATE (license_id) ON installation_license TO bastionos_app;
