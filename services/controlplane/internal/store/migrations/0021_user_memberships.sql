-- 0021: whether a user belongs to any organization other than one, whatever
-- the status of that organization.
--
-- bastionos_user_organizations lists active organizations only, which is
-- right after login but not when deciding who may change a user's
-- password: a user is global to the installation, so an organization
-- administrator may set it only for a user who belongs to their
-- organization alone, and a membership in a disabled organization still
-- counts (it comes back when the organization is enabled again). Like the
-- other function it reads only the memberships of the user named, and
-- returns nothing but a boolean.
CREATE FUNCTION bastionos_user_in_other_org(p_user uuid, p_org uuid) RETURNS boolean
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
DECLARE
  found boolean;
BEGIN
  PERFORM set_config('bastionos.member_lookup', p_user::text, true);
  SELECT EXISTS (SELECT 1 FROM org_members m WHERE m.user_id = p_user AND m.org_id <> p_org) INTO found;
  PERFORM set_config('bastionos.member_lookup', '', true);
  RETURN found;
END
$$;
