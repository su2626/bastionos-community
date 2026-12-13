-- 0092: web interfaces of administration as assets (ADR-0125).
--
-- An asset that offers the protocol "web" is opened in an isolated
-- browser at the browser service. web_settings holds how: the scheme
-- (https or http), the page opened first, and how the browser signs in
-- (a form, HTTP authentication or nothing, with optional CSS selectors
-- of the fields). The control plane validates it; the check here bounds
-- its shape and size only.
--
-- web_certificate is the public key of the asset's certificate trusted on
-- first use when no system authority vouches for it: the SHA-256 of the
-- DER SubjectPublicKeyInfo, lowercase hex pairs separated by colons, as
-- rdp_certificate (0068). Administrators clear it when the interface's key
-- changes.

ALTER TABLE assets ADD COLUMN web_settings jsonb
  CHECK (web_settings IS NULL OR (jsonb_typeof(web_settings) = 'object' AND octet_length(web_settings::text) <= 4096));

ALTER TABLE assets ADD COLUMN web_certificate text
  CHECK (web_certificate IS NULL OR web_certificate ~ '^([0-9a-f]{2}:){31}[0-9a-f]{2}$');

GRANT INSERT (web_settings), UPDATE (web_settings, web_certificate) ON assets TO bastionos_app;

-- A terminal ticket may open a web asset (mode web), decided for the
-- protocol web.
ALTER TABLE terminal_tickets DROP CONSTRAINT terminal_tickets_mode_check;
ALTER TABLE terminal_tickets
  ADD CONSTRAINT terminal_tickets_mode_check CHECK (mode IN ('ssh', 'sftp', 'exec', 'rdp', 'vnc', 'rotate', 'sql', 'telnet', 'web'));
