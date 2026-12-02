-- 0012: administrators terminate connections (EP-SSH-05,
-- docs/features/SSH-GATEWAY.md §6).
--
-- An administrator asks for an open connection (authorized or active) to
-- end, with a reason. The request is recorded on the row; the gateway that
-- holds the connection learns it at its next heartbeat, closes the session
-- and ends the connection with reason 'terminated'. Requesting again changes
-- nothing. last_seen_at is the gateway's last heartbeat.

ALTER TABLE connections
  ADD COLUMN terminate_requested_at timestamptz,
  ADD COLUMN terminated_by uuid REFERENCES users(id),
  ADD COLUMN terminate_reason text NOT NULL DEFAULT ''
    CHECK (length(terminate_reason) <= 500 AND terminate_reason !~ '[[:cntrl:]]'),
  ADD COLUMN last_seen_at timestamptz,
  ADD CONSTRAINT connections_termination CHECK ((terminate_requested_at IS NULL) = (terminated_by IS NULL));

GRANT UPDATE (terminate_requested_at, terminated_by, terminate_reason, last_seen_at) ON connections TO bastionos_app;
