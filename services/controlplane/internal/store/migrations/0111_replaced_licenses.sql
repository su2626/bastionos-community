-- 0111: the licenses that one imported here replaces (ADR-0162).
--
-- replaced_at is the start of the imported license that signs that it
-- replaces this one: from then on, importing this one again is refused. The
-- row exists even for a license that never had a contact.

ALTER TABLE license_contacts ADD COLUMN replaced_at timestamptz;
GRANT UPDATE (replaced_at) ON license_contacts TO bastionos_app;
