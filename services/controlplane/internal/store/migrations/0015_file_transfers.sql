-- 0015: file operations over SFTP (EP-SSH-03, ADR-0024,
-- docs/features/SSH-FILE-TRANSFERS.md).
--
-- One row per file operation of an SFTP channel, reported by the gateway
-- that holds the connection when the operation ends: a file read
-- (download) or written (upload) with its byte count, or a change to the
-- target's files (remove, rename, mkdir, rmdir, setstat, symlink, link).
-- Refused operations are kept too (outcome 'denied'), as are files still
-- open when the channel ended ('interrupted'). The gateway chooses the ID,
-- so that a retried report is recorded once. Rows are never deleted by
-- the application.

CREATE TABLE file_transfers (
  id             uuid PRIMARY KEY,
  org_id         uuid NOT NULL REFERENCES organizations(id),
  connection_id  uuid NOT NULL,
  channel        integer NOT NULL CHECK (channel BETWEEN 1 AND 10000),
  operation      text NOT NULL CHECK (operation IN ('download', 'upload', 'remove', 'rename', 'mkdir', 'rmdir',
                                                    'setstat', 'symlink', 'link')),
  path           text NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
  target_path    text NOT NULL DEFAULT '' CHECK (length(target_path) <= 4096),
  bytes          bigint NOT NULL DEFAULT 0 CHECK (bytes >= 0),
  outcome        text NOT NULL CHECK (outcome IN ('ok', 'failed', 'denied', 'interrupted')),
  started_at     timestamptz NOT NULL,
  ended_at       timestamptz NOT NULL,
  recorded_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, connection_id) REFERENCES connections (org_id, id),
  CHECK (ended_at >= started_at)
);
CREATE INDEX file_transfers_connection ON file_transfers (org_id, connection_id, started_at);
SELECT bastionos_enable_tenant_rls('file_transfers');

GRANT SELECT, INSERT ON file_transfers TO bastionos_app;
