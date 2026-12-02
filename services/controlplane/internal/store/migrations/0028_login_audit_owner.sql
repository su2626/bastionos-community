-- The organization that owns an account: the one of its directory
-- (ADR-0030) or of its identity provider (ADR-0031), if any. A login is an
-- event of the installation (the session is global), recorded in the
-- system organization; a copy goes to the owning organization so that its
-- administrators see their members' logins without access to the system
-- organization.
CREATE FUNCTION bastionos_user_owner(p_user uuid) RETURNS uuid
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
DECLARE
  owner uuid;
BEGIN
  PERFORM set_config('bastionos.member_lookup', p_user::text, true);
  SELECT o.org_id INTO owner FROM (
    SELECT d.org_id FROM directory_users d WHERE d.user_id = p_user
    UNION ALL
    SELECT i.org_id FROM sso_identities i WHERE i.user_id = p_user
  ) o LIMIT 1;
  PERFORM set_config('bastionos.member_lookup', '', true);
  RETURN owner;
END
$$;
