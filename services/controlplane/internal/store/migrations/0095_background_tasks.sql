-- 0095: background tasks (ADR-0128).
--
-- One row per task the control plane and its retention jobs run on a
-- schedule: when it last started and ended, how it went, what it handled,
-- and how many runs and failures it counted. The console's Background
-- tasks page reads it. Installation-wide: no organization, no row-level
-- security. last_error is a short message for administrators, never a
-- secret (the control plane writes the error it would log).

CREATE TABLE background_tasks (
  name            text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
  last_started_at timestamptz NOT NULL,
  last_ended_at   timestamptz NOT NULL,
  last_outcome    text NOT NULL CHECK (last_outcome IN ('ok', 'failed')),
  last_count      bigint NOT NULL DEFAULT 0 CHECK (last_count >= 0),
  last_failure_at timestamptz,
  last_error      text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 300),
  runs            bigint NOT NULL DEFAULT 0 CHECK (runs >= 0),
  failures        bigint NOT NULL DEFAULT 0 CHECK (failures >= 0)
);

GRANT SELECT, INSERT, UPDATE ON background_tasks TO bastionos_app;
