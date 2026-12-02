-- 0018: the installation's license (EP-LIC-02, ADR-0013,
-- docs/features/LICENSE-VERIFICATION.md).
--
-- One row, created here, that belongs to the installation (no org_id, no
-- row-level security, like users):
--
-- * installation_id: the identifier a license may be bound to
--   (instance_binding). Random, created once, never changed.
-- * license and registry: the documents as imported, exact bytes. They are
--   verified again on every read, so a license expires, and a newer
--   registry revokes it, without any job. NULL license: Community.
-- * registry_version: the highest trust registry version ever accepted.
--   It only grows, even when the license is removed: an older registry is
--   refused (rollback protection).
-- * seat_overage_since: when the privileged users first exceeded the
--   license's seats, cleared when they no longer do. Premium modules are
--   limited 7 days after it (decision of the product owner, 2026-11-17);
--   the core never is.
--
-- A license names no user, asset or secret: nothing here is sensitive.
-- Imports and removals are audited in the system organization.

CREATE TABLE installation_license (
  id                 smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  installation_id    uuid NOT NULL DEFAULT gen_random_uuid(),
  license            bytea CHECK (license IS NULL OR length(license) <= 65536),
  registry           bytea CHECK (registry IS NULL OR length(registry) <= 65536),
  registry_version   bigint NOT NULL DEFAULT 0 CHECK (registry_version >= 0),
  imported_at        timestamptz,
  imported_by        uuid REFERENCES users(id),
  seat_overage_since timestamptz,
  updated_at         timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT installation_license_import CHECK ((license IS NULL) = (imported_at IS NULL))
);
INSERT INTO installation_license (id) VALUES (1);

GRANT SELECT ON installation_license TO bastionos_app;
GRANT UPDATE (license, registry, registry_version, imported_at, imported_by, seat_overage_since, updated_at)
  ON installation_license TO bastionos_app;

-- The registry version never decreases, whatever the application sends.
CREATE FUNCTION installation_license_registry_monotonic() RETURNS trigger
  LANGUAGE plpgsql
  AS $$
BEGIN
  IF NEW.registry_version < OLD.registry_version THEN
    RAISE EXCEPTION 'trust registry version cannot decrease' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER installation_license_registry_monotonic BEFORE UPDATE ON installation_license
  FOR EACH ROW EXECUTE FUNCTION installation_license_registry_monotonic();
