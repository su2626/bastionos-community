-- 0073: exports from the SQL workbench (ADR-0093).
--
-- A fourth action of access policies, export: downloading a table, a
-- schema or a database from the workbench's graphical mode. connect does
-- not give it. A deny that took everything away keeps doing so: the
-- denies holding the three earlier actions get export too, and a deny
-- written without actions by a replica of the previous version gets the
-- four.
--
-- Each export is a file operation of the connection, reported by the
-- database gateway when it ends: operation export, its byte count and the
-- SHA-256 of what the browser received.

ALTER TABLE access_policies DROP CONSTRAINT access_policies_actions;
ALTER TABLE access_policies NO FORCE ROW LEVEL SECURITY;
UPDATE access_policies SET actions = '{connect,download,export,upload}'::text[]
  WHERE effect = 'deny' AND actions @> '{connect,download,upload}'::text[];
ALTER TABLE access_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE access_policies ADD CONSTRAINT access_policies_actions CHECK (
  cardinality(actions) BETWEEN 1 AND 4 AND actions <@ '{connect,download,export,upload}'::text[]);

CREATE OR REPLACE FUNCTION access_policies_default_actions() RETURNS trigger
  LANGUAGE plpgsql
  AS $$
BEGIN
  IF NEW.actions IS NULL OR (TG_OP = 'UPDATE' AND NEW.effect IS DISTINCT FROM OLD.effect
      AND current_setting('bastionos.policy_actions', true) IS DISTINCT FROM 'on') THEN
    NEW.actions := CASE NEW.effect WHEN 'allow' THEN '{connect}'::text[] ELSE '{connect,download,export,upload}'::text[] END;
  END IF;
  RETURN NEW;
END
$$;

ALTER TABLE connections DROP CONSTRAINT connections_actions_check;
ALTER TABLE connections ADD CONSTRAINT connections_actions_check CHECK (
  cardinality(actions) BETWEEN 1 AND 4 AND actions <@ '{connect,download,export,upload}'::text[]);

ALTER TABLE file_transfers DROP CONSTRAINT file_transfers_operation_check;
ALTER TABLE file_transfers ADD CONSTRAINT file_transfers_operation_check CHECK (
  operation IN ('download', 'upload', 'remove', 'rename', 'mkdir', 'rmdir', 'setstat', 'symlink', 'link', 'export'));
ALTER TABLE file_transfers ADD COLUMN sha256 text CHECK (sha256 ~ '^[0-9a-f]{64}$');
