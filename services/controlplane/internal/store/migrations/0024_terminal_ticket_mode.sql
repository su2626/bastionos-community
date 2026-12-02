-- 0024: what a terminal ticket opens (EP-SSH-02, EP-SSH-03,
-- docs/features/SSH-WEB-TERMINAL.md): a shell (`ssh`, needs the connect
-- action) or files (`sftp`, needs download or upload). The gateway takes
-- the mode from the redeemed ticket, never from the browser.

ALTER TABLE terminal_tickets
  ADD COLUMN mode text NOT NULL DEFAULT 'ssh' CHECK (mode IN ('ssh', 'sftp'));
