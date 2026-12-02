-- 0026: login of directory users (ADR-0030).
--
-- A user a directory owns checks their password against that directory, not
-- against a local hash. At login nothing scopes the transaction to an
-- organization yet, so, like bastionos_user_organizations, a function reads
-- the one link of the user named, under a policy that shows that user's row
-- alone, and returns nothing but where the link points.

CREATE POLICY user_lookup ON directory_users FOR SELECT
  USING (user_id = NULLIF(current_setting('bastionos.member_lookup', true), '')::uuid);

CREATE FUNCTION bastionos_user_directory(p_user uuid)
  RETURNS TABLE (org_id uuid, directory_id uuid, external_id text)
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
BEGIN
  PERFORM set_config('bastionos.member_lookup', p_user::text, true);
  RETURN QUERY SELECT u.org_id, u.directory_id, u.external_id FROM directory_users u WHERE u.user_id = p_user;
  PERFORM set_config('bastionos.member_lookup', '', true);
END
$$;

-- The lockout of a user who has no local credential (a directory user):
-- the directory checks the password and keeps its own lockout, but the
-- second factor is checked here, so its wrong codes are counted here, as
-- local_credentials counts them for local users.
CREATE TABLE external_lockouts (
  user_id         uuid PRIMARY KEY REFERENCES users(id),
  failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  locked_until    timestamptz
);
GRANT SELECT, INSERT ON external_lockouts TO bastionos_app;
GRANT UPDATE (failed_attempts, locked_until) ON external_lockouts TO bastionos_app;
