-- 0084: deleting a directory that has synchronized (ADR-0115).
--
-- A directory that never synchronized is still deleted outright. One that
-- did is retired instead: the row stays, with deleted_at, so its run
-- history and the audit keep resolving; it leaves every listing and its
-- name is free again.
--
-- * The links of its users are released (released_at): the users stay,
--   disabled, and no longer sign in through it. A user has at most one
--   live link, so a later directory may link them again.
-- * The BastionOS group each of its groups fed is kept in
--   released_group_id, and group_id is cleared, so a later directory may
--   feed that group.
-- * A later directory of the organization that reads the same immutable
--   identifier (same id_attribute, same value) takes the released user or
--   group back, instead of reporting a taken name.

ALTER TABLE directories ADD COLUMN deleted_at timestamptz;
ALTER TABLE directories ADD CONSTRAINT directories_deleted_disabled CHECK (deleted_at IS NULL OR status = 'disabled');
DROP INDEX directories_name;
CREATE UNIQUE INDEX directories_name ON directories (org_id, lower(name)) WHERE deleted_at IS NULL;
GRANT UPDATE (deleted_at) ON directories TO bastionos_app;

ALTER TABLE directory_users ADD COLUMN released_at timestamptz;
ALTER TABLE directory_users DROP CONSTRAINT directory_users_user_id_key;
CREATE UNIQUE INDEX directory_users_user ON directory_users (user_id) WHERE released_at IS NULL;
CREATE INDEX directory_users_released ON directory_users (org_id, external_id) WHERE released_at IS NOT NULL;
GRANT UPDATE (released_at) ON directory_users TO bastionos_app;

ALTER TABLE directory_groups ADD COLUMN released_group_id uuid;
ALTER TABLE directory_groups ADD CONSTRAINT directory_groups_released_group
  FOREIGN KEY (org_id, released_group_id) REFERENCES groups (org_id, id);
GRANT UPDATE (released_group_id) ON directory_groups TO bastionos_app;

-- Login looks at the live link only. The owner of a login (0028) still
-- reads any link: a released user stays in the organization of its directory.
CREATE OR REPLACE FUNCTION bastionos_user_directory(p_user uuid)
  RETURNS TABLE (org_id uuid, directory_id uuid, external_id text)
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
BEGIN
  PERFORM set_config('bastionos.member_lookup', p_user::text, true);
  RETURN QUERY SELECT u.org_id, u.directory_id, u.external_id FROM directory_users u
    WHERE u.user_id = p_user AND u.released_at IS NULL;
  PERFORM set_config('bastionos.member_lookup', '', true);
END
$$;
