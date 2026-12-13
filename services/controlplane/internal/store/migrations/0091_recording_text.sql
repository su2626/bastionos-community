-- 0090: search in session recordings (ADR-0122,
-- docs/features/RECORDING-SEARCH.md).
--
-- The control plane extracts the text lines of each stored terminal
-- recording and keeps them here, one row per line with its offset in the
-- recording, so that an auditor can find every session that displayed a
-- word and open its replay at that moment. This is a plaintext copy of
-- what the terminals displayed (redacted with the command-line rules):
-- it lives as long as the recording, and retention deletes it with the
-- object. The application role reads and inserts lines; only the schema
-- owner deletes them (retention, `controlplane recordings forget-text`).
--
-- recording_text_state says, for each recording the indexer took, whether
-- it was indexed, skipped (no text: a remote desktop) or failed (it does
-- not decrypt: it would not replay either). 'indexing' is a claim: a claim
-- older than ten minutes is taken again.

ALTER TABLE recordings ADD CONSTRAINT recordings_org_id_id_key UNIQUE (org_id, id);

CREATE TABLE recording_text_state (
  org_id        uuid NOT NULL REFERENCES organizations(id),
  recording_id  uuid NOT NULL,
  status        text NOT NULL CHECK (status IN ('indexing', 'indexed', 'skipped', 'failed')),
  lines         integer NOT NULL DEFAULT 0 CHECK (lines BETWEEN 0 AND 50000),
  truncated     boolean NOT NULL DEFAULT false,
  claimed_at    timestamptz NOT NULL DEFAULT now(),
  indexed_at    timestamptz,
  PRIMARY KEY (org_id, recording_id),
  FOREIGN KEY (org_id, recording_id) REFERENCES recordings (org_id, id),
  CHECK ((status = 'indexing') = (indexed_at IS NULL))
);
SELECT bastionos_enable_tenant_rls('recording_text_state');
GRANT SELECT, INSERT ON recording_text_state TO bastionos_app;
GRANT UPDATE (status, lines, truncated, claimed_at, indexed_at) ON recording_text_state TO bastionos_app;

CREATE TABLE recording_text (
  org_id        uuid NOT NULL REFERENCES organizations(id),
  recording_id  uuid NOT NULL,
  line          integer NOT NULL CHECK (line BETWEEN 1 AND 50000),
  at_ms         bigint NOT NULL CHECK (at_ms >= 0),
  text          text NOT NULL CHECK (length(text) BETWEEN 1 AND 2000),
  PRIMARY KEY (org_id, recording_id, line),
  FOREIGN KEY (org_id, recording_id) REFERENCES recordings (org_id, id)
);
SELECT bastionos_enable_tenant_rls('recording_text');
GRANT SELECT, INSERT ON recording_text TO bastionos_app;

-- The indexer looks for stored recordings without a state, newest first.
CREATE INDEX recordings_stored_idx ON recordings (org_id, ended_at DESC) WHERE status = 'stored';

-- Substring search (ILIKE '%…%') uses trigram indexes when pg_trgm can be
-- created: it is a trusted extension (PostgreSQL 13+), so the login that
-- owns the database may. Otherwise searches scan the organization's rows
-- and the control plane says so at startup.
DO $$
DECLARE
  ns text;
BEGIN
  BEGIN
    CREATE EXTENSION IF NOT EXISTS pg_trgm;
  EXCEPTION WHEN insufficient_privilege OR undefined_file OR feature_not_supported THEN
    RAISE NOTICE 'pg_trgm not available: recording search will scan rows';
  END;
  SELECT n.nspname INTO ns FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'pg_trgm';
  IF ns IS NOT NULL THEN
    EXECUTE format('CREATE INDEX recording_text_trgm ON recording_text USING gin (text %I.gin_trgm_ops)', ns);
    EXECUTE format('CREATE INDEX commands_trgm ON commands USING gin (command %I.gin_trgm_ops)', ns);
  END IF;
END
$$;
