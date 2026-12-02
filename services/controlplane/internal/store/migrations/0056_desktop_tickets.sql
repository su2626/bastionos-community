-- 0056: remote desktops through guacd (ADR-0067). A terminal ticket may
-- open an RDP or VNC desktop; it is decided for the protocol of the same
-- name.
ALTER TABLE terminal_tickets DROP CONSTRAINT terminal_tickets_mode_check;
ALTER TABLE terminal_tickets
  ADD CONSTRAINT terminal_tickets_mode_check CHECK (mode IN ('ssh', 'sftp', 'exec', 'rdp', 'vnc'));
