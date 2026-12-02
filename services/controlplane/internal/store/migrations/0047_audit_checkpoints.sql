-- 0047: signed audit checkpoints (EP-AUD-04, ADR-0054).
--
-- * At a regular interval the control plane signs the hash of each
--   organization's latest event with the Ed25519 Transit key
--   audit-checkpoints; the private key never leaves OpenBao.
-- * (org_id, seq) names the event signed. A head without new events is
--   signed again every hour, so that a recent checkpoint shows signing
--   goes on; two replicas may sign the same head at once, both are valid.
-- * signed_at is part of the signed message, as stored (microseconds).
-- * Append-only for the application, tenant-scoped like audit_events.

CREATE TABLE audit_checkpoints (
  org_id       uuid NOT NULL REFERENCES organizations(id),
  seq          bigint NOT NULL CHECK (seq >= 1),
  hash         bytea NOT NULL CHECK (length(hash) = 32),
  signed_at    timestamptz NOT NULL,
  key_version  integer NOT NULL CHECK (key_version >= 1),
  signature    bytea NOT NULL CHECK (length(signature) = 64),
  PRIMARY KEY (org_id, seq, signed_at)
);
SELECT bastionos_enable_tenant_rls('audit_checkpoints');

GRANT SELECT, INSERT ON audit_checkpoints TO bastionos_app;
