-- 0102: broadcast of the web terminal (ADR-0148).
--
-- The console can send what a user types in one web terminal to up to
-- three others of theirs. Each terminal receives the keys as its own and
-- the gateway checks, records and reports them on each connection as on
-- any other: nothing is decided here. A command entered while its terminal
-- was in a broadcast names it, so that the history shows which lines went
-- to several targets at once and lists them together. The broadcast is an
-- ID the console draws; there is no row of its own.

ALTER TABLE commands ADD COLUMN broadcast uuid;

CREATE INDEX commands_broadcast ON commands (org_id, broadcast) WHERE broadcast IS NOT NULL;
