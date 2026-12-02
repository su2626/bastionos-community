-- 0074: file operations recorded before they reach the target (ADR-0097).
--
-- The SSH gateway reports each SFTP operation as started before the
-- request reaches the target, then its end with the same ID. The end
-- completes the started row: its outcome, byte count and end time, once
-- (only a row still 'started' changes). A row left 'started' is an
-- operation whose end was never reported: the gateway was lost meanwhile.
-- Rows are still never deleted by the application.

ALTER TABLE file_transfers DROP CONSTRAINT file_transfers_outcome_check;
ALTER TABLE file_transfers ADD CONSTRAINT file_transfers_outcome_check CHECK (
  outcome IN ('ok', 'failed', 'denied', 'interrupted', 'started'));

GRANT UPDATE (outcome, bytes, ended_at) ON file_transfers TO bastionos_app;
