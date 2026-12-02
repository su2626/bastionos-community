-- 0014: actions of access policies (EP-SSH-03, ADR-0024,
-- docs/features/ACCESS-POLICIES.md §1).
--
-- An allow grants its actions; a deny takes its actions away. The actions
-- a connection gets are those granted by the applicable allows minus those
-- taken by the applicable denies; none left denies the connection.
--
-- * connect:  shells and commands;
-- * upload:   sending files and changing the target's files over SFTP;
-- * download: reading files over SFTP.
--
-- Existing policies keep what they did: an allow granted shells and
-- commands only (SFTP was refused), a deny refused the whole connection.
-- A connection records the actions it was granted.

ALTER TABLE access_policies ADD COLUMN actions text[];

-- The schema owner runs migrations, and row-level security is forced on
-- the owner too: with no organization set it sees no policy. Lift that for
-- the backfill only; this migration's transaction restores it, and the
-- table is locked until then.
ALTER TABLE access_policies NO FORCE ROW LEVEL SECURITY;
UPDATE access_policies SET actions = CASE effect WHEN 'allow' THEN '{connect}'::text[] ELSE '{connect,download,upload}'::text[] END;
ALTER TABLE access_policies FORCE ROW LEVEL SECURITY;

-- Replicas of the previous version keep serving during a rolling upgrade
-- (expand-only migrations, DATABASE-SCHEMA.md §2). They insert policies
-- without actions, and they change a policy's effect without its actions.
-- Both get the defaults of the effect, as above. This version says it
-- writes actions itself with SET LOCAL bastionos.policy_actions = 'on'.
-- A later release that no longer runs next to such replicas drops this
-- trigger.
CREATE FUNCTION access_policies_default_actions() RETURNS trigger
  LANGUAGE plpgsql
  AS $$
BEGIN
  IF NEW.actions IS NULL OR (TG_OP = 'UPDATE' AND NEW.effect IS DISTINCT FROM OLD.effect
      AND current_setting('bastionos.policy_actions', true) IS DISTINCT FROM 'on') THEN
    NEW.actions := CASE NEW.effect WHEN 'allow' THEN '{connect}'::text[] ELSE '{connect,download,upload}'::text[] END;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER access_policies_default_actions BEFORE INSERT OR UPDATE OF effect ON access_policies
  FOR EACH ROW EXECUTE FUNCTION access_policies_default_actions();
ALTER TABLE access_policies
  ALTER COLUMN actions SET NOT NULL,
  ADD CONSTRAINT access_policies_actions CHECK (
    cardinality(actions) BETWEEN 1 AND 3 AND actions <@ '{connect,download,upload}'::text[]);

GRANT INSERT (actions), UPDATE (actions) ON access_policies TO bastionos_app;

ALTER TABLE connections ADD COLUMN actions text[] NOT NULL DEFAULT '{connect}'
  CHECK (cardinality(actions) BETWEEN 1 AND 3 AND actions <@ '{connect,download,upload}'::text[]);
GRANT INSERT (actions) ON connections TO bastionos_app;
