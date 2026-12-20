-- 0103: external members come in through their portal only (ADR-0043,
-- amended 2026-12-19).
--
-- A user who is an external member of an organization that has an
-- external access portal, and a member of no organization as an inside
-- member, works through the portal only: the console, API tokens and the
-- SSH gateway refuse them from inside. The check is made at sign-in and on
-- every request of a session opened inside, before any organization is
-- selected, so it reads across tenants: the memberships of the single user
-- named (policy member_lookup), then each of their external organizations
-- in its own scope. It returns a boolean only, never a row.
--
-- Tenant tables force row-level security on their owner too; the caller's
-- scope is put back. search_path is pinned: the function runs with its
-- owner's rights.

CREATE FUNCTION bastionos_user_portal_only(p_user uuid) RETURNS boolean
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
  AS $$
DECLARE
  scope    text := COALESCE(current_setting('bastionos.org_id', true), '');
  external uuid[];
  inside   boolean;
  o        uuid;
  found    boolean := false;
BEGIN
  PERFORM set_config('bastionos.member_lookup', p_user::text, true);
  SELECT COALESCE(array_agg(m.org_id) FILTER (WHERE m.external), '{}'),
         COALESCE(bool_or(NOT m.external), false)
    INTO external, inside
    FROM public.org_members m WHERE m.user_id = p_user;
  PERFORM set_config('bastionos.member_lookup', '', true);
  IF NOT inside THEN
    FOREACH o IN ARRAY external LOOP
      PERFORM set_config('bastionos.org_id', o::text, true);
      IF EXISTS (SELECT 1 FROM public.relays r WHERE r.org_id = o) THEN
        found := true;
        EXIT;
      END IF;
    END LOOP;
  END IF;
  PERFORM set_config('bastionos.org_id', scope, true);
  RETURN found;
EXCEPTION WHEN OTHERS THEN
  PERFORM set_config('bastionos.member_lookup', '', true);
  PERFORM set_config('bastionos.org_id', scope, true);
  RAISE;
END
$$;

REVOKE ALL ON FUNCTION bastionos_user_portal_only(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bastionos_user_portal_only(uuid) TO bastionos_app;
