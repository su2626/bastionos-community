-- 0061: SQL workbench (ADR-0073). A terminal ticket of mode sql opens the
-- workbench: the database gateway redeems it as a client's connection to
-- the account's SQL protocol.
ALTER TABLE terminal_tickets DROP CONSTRAINT terminal_tickets_mode_check;
ALTER TABLE terminal_tickets
  ADD CONSTRAINT terminal_tickets_mode_check CHECK (mode IN ('ssh', 'sftp', 'exec', 'rdp', 'vnc', 'rotate', 'sql'));
