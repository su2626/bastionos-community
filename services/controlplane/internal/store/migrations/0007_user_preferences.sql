-- 0007: per-user interface preferences (ADR-0015): the interface theme,
-- the web terminal colour theme and the language. Stored by the control
-- plane, not only in the browser, so a user finds them on every device.
--
-- * One row per user, created on the first change; a user without a row
--   has the defaults. Like users, the table belongs to the installation,
--   not to an organization.
-- * The accepted values are defined in code (package iam, preferences.go)
--   and in the API contract; the database only constrains their format,
--   like role and platform identifiers.
-- * Not security relevant: changes are not audited.

CREATE TABLE user_preferences (
  user_id        uuid PRIMARY KEY REFERENCES users(id),
  ui_theme       text NOT NULL CHECK (ui_theme ~ '^[a-z][a-z0-9-]{0,31}$'),
  terminal_theme text NOT NULL CHECK (terminal_theme ~ '^[a-z][a-z0-9-]{0,31}$'),
  locale         text NOT NULL CHECK (locale ~ '^[a-z]{2,8}$'),
  updated_at     timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT ON user_preferences TO bastionos_app;
GRANT INSERT (user_id, ui_theme, terminal_theme, locale, updated_at) ON user_preferences TO bastionos_app;
GRANT UPDATE (ui_theme, terminal_theme, locale, updated_at) ON user_preferences TO bastionos_app;
