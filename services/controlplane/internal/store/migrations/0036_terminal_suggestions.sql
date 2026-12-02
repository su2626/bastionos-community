-- 0036: whether the web terminal suggests the rest of the command line
-- while typing (ADR-0041). One more interface preference (0007): on by
-- default, a user may turn it off. Not security relevant: the suggestions
-- live in the browser and what is accepted reaches the gateway as typed
-- keys, under the command policies and the audit like any other.

ALTER TABLE user_preferences ADD COLUMN terminal_suggestions boolean NOT NULL DEFAULT true;

GRANT INSERT (terminal_suggestions) ON user_preferences TO bastionos_app;
GRANT UPDATE (terminal_suggestions) ON user_preferences TO bastionos_app;
