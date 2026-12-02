-- 0005: audit events (EP-AUD-01, ADR-0021).
--
-- * One hash chain per organization: (org_id, seq) is gap-free, and each
--   envelope embeds the SHA-256 of the previous one. `hash` is the SHA-256
--   of the exact `envelope` bytes, stored as written (bytea, not jsonb,
--   which would re-encode them).
-- * Installation-level events belong to the system organization.
-- * Append-only: the application role may insert and read, never update or
--   delete. Retention (EP-AUD-05) will run as the migration owner.
-- * Tenant-scoped like every table with org_id; the writer switches the
--   transaction's scope to the event's organization for the insert.

CREATE TABLE audit_events (
  org_id    uuid NOT NULL REFERENCES organizations(id),
  seq       bigint NOT NULL CHECK (seq >= 1),
  id        uuid NOT NULL UNIQUE,
  schema    text NOT NULL CHECK (schema ~ '^bastionos\.audit\.[a-z0-9_]+(\.[a-z0-9_]+)+/v[0-9]+$'),
  time      timestamptz NOT NULL,
  envelope  bytea NOT NULL CHECK (length(envelope) <= 65536),
  hash      bytea NOT NULL CHECK (length(hash) = 32),
  PRIMARY KEY (org_id, seq)
);
CREATE INDEX audit_events_time ON audit_events (org_id, time);
SELECT bastionos_enable_tenant_rls('audit_events');

GRANT SELECT, INSERT ON audit_events TO bastionos_app;
