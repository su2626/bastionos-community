-- 0062: Telnet targets through the SSH gateway (ADR-0074). A terminal
-- ticket may open a shell on a target reached by Telnet; it is decided for
-- the protocol telnet.
ALTER TABLE terminal_tickets DROP CONSTRAINT terminal_tickets_mode_check;
ALTER TABLE terminal_tickets
  ADD CONSTRAINT terminal_tickets_mode_check CHECK (mode IN ('ssh', 'sftp', 'exec', 'rdp', 'vnc', 'rotate', 'sql', 'telnet'));
