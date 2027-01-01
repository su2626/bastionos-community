-- 0112: how the first factor of a session was given (ADR-0030).
--
-- Kept from the partial session to the full one, so that the audit events
-- of the second factor name the directory or the identity provider that
-- checked the user, not "local". Sessions opened before keep "local", which
-- is what their events said.

ALTER TABLE sessions ADD COLUMN method text NOT NULL DEFAULT 'local' CHECK (length(method) BETWEEN 1 AND 64);
GRANT INSERT (method) ON sessions TO bastionos_app;
