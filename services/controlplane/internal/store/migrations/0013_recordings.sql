-- 0013: session recordings (EP-SSH-04, ADR-0023,
-- docs/features/SSH-RECORDINGS.md).
--
-- One row per recorded session channel of a connection. The object in S3
-- holds the encrypted asciicast; the row keeps where it is, the Transit
-- ciphertext of its data key, its size and SHA-256 (of the stored object),
-- so that a missing or replaced object is noticed. The gateway that holds
-- the connection reports the recording once it is uploaded (status
-- 'stored') or when the upload failed ('failed', the object is missing).
-- Rows are never deleted by the application.

CREATE TABLE recordings (
  id             uuid PRIMARY KEY,
  org_id         uuid NOT NULL REFERENCES organizations(id),
  connection_id  uuid NOT NULL,
  channel        integer NOT NULL CHECK (channel BETWEEN 1 AND 10000),
  status         text NOT NULL CHECK (status IN ('stored', 'failed')),
  object_key     text NOT NULL CHECK (object_key ~ '^recordings/[0-9a-f-]{36}/[0-9a-f-]{36}/[0-9]{1,5}\.bosrec$'),
  key_ciphertext text NOT NULL CHECK (key_ciphertext ~ '^vault:v[0-9]+:[A-Za-z0-9+/=]+$' AND length(key_ciphertext) <= 1024),
  size_bytes     bigint NOT NULL CHECK (size_bytes >= 0),
  sha256         text NOT NULL CHECK (sha256 ~ '^([0-9a-f]{64})?$'),
  started_at     timestamptz NOT NULL,
  ended_at       timestamptz NOT NULL,
  recorded_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, connection_id, channel),
  FOREIGN KEY (org_id, connection_id) REFERENCES connections (org_id, id),
  CHECK (ended_at >= started_at)
);
SELECT bastionos_enable_tenant_rls('recordings');

GRANT SELECT ON recordings TO bastionos_app;
GRANT INSERT ON recordings TO bastionos_app;
