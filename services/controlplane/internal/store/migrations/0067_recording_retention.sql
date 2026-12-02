-- 0067: retention of session recordings (ADR-0082). A recording older than
-- the retention duration has its object deleted from the bucket by
-- `controlplane recordings purge`; its row stays, marked 'purged' with the
-- time, so the connection's history still says a recording existed and
-- when it went. The application role still only reads and inserts: the
-- purge runs as the schema owner.

ALTER TABLE recordings DROP CONSTRAINT recordings_status_check;
ALTER TABLE recordings ADD CONSTRAINT recordings_status_check
  CHECK (status IN ('stored', 'failed', 'purged'));
ALTER TABLE recordings ADD COLUMN purged_at timestamptz;
ALTER TABLE recordings ADD CONSTRAINT recordings_purged_at_check
  CHECK ((status = 'purged') = (purged_at IS NOT NULL));

-- The purge reads the oldest recordings not yet purged, organization by
-- organization.
CREATE INDEX recordings_retention_idx ON recordings (org_id, ended_at) WHERE status <> 'purged';
