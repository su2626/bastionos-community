-- 0041: command history of an organization (EP-AUD-02,
-- docs/features/SSH-COMMANDS.md §4).
--
-- The history lists the commands of every connection of an organization
-- by start time, newest first, a page at a time: the index gives that
-- order (and its date bounds) without sorting. Its text filters are
-- substrings checked row by row along it.

CREATE INDEX commands_history ON commands (org_id, started_at DESC, id DESC);
