-- 0016: command records (EP-SSH-06, ADR-0025,
-- docs/features/SSH-COMMANDS.md).
--
-- One row per command observed by the gateway that holds the connection:
-- the command a session channel was opened to run ('exec'), or a line the
-- user entered at a terminal ('terminal'), as the terminal displayed it.
-- The gateway reports a command before the user sees its result and
-- chooses the ID, so that a retried report is recorded once. The exit
-- status of an 'exec' command is set once, when the target sends it: the
-- application may only fill exit_status and ended_at, and only while they
-- are empty. Rows are never deleted by the application.

CREATE TABLE commands (
  id             uuid PRIMARY KEY,
  org_id         uuid NOT NULL REFERENCES organizations(id),
  connection_id  uuid NOT NULL,
  channel        integer NOT NULL CHECK (channel BETWEEN 1 AND 10000),
  source         text NOT NULL CHECK (source IN ('exec', 'terminal')),
  command        text NOT NULL CHECK (length(command) BETWEEN 1 AND 4096),
  redacted       boolean NOT NULL DEFAULT false,
  truncated      boolean NOT NULL DEFAULT false,
  exit_status    integer CHECK (exit_status BETWEEN 0 AND 255),
  started_at     timestamptz NOT NULL,
  ended_at       timestamptz,
  recorded_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, connection_id) REFERENCES connections (org_id, id),
  CHECK ((exit_status IS NULL) = (ended_at IS NULL)),
  CHECK (exit_status IS NULL OR source = 'exec'),
  CHECK (ended_at IS NULL OR ended_at >= started_at)
);
CREATE INDEX commands_connection ON commands (org_id, connection_id, id);
SELECT bastionos_enable_tenant_rls('commands');

GRANT SELECT, INSERT ON commands TO bastionos_app;
GRANT UPDATE (exit_status, ended_at) ON commands TO bastionos_app;
