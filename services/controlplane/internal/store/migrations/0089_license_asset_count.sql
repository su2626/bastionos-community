-- 0089: the assets the license counts, for the admission of an asset.
--
-- The asset cap is checked in the transaction that adds the asset
-- (ADR-0098, ADR-0106): that transaction is scoped to one organization and
-- must not take a second connection to count the others. This function
-- counts the assets the license counts, every asset of every organization
-- (the system one included), whatever the scope of the caller. It returns
-- a number only, never a row.
--
-- Tenant tables force row-level security on their owner too, so the count
-- reads each organization in its own scope and puts the caller's scope
-- back. search_path is pinned: the function runs with its owner's rights.

CREATE FUNCTION bastionos_license_asset_count() RETURNS bigint
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
  AS $$
DECLARE
  scope text := COALESCE(current_setting('bastionos.org_id', true), '');
  o     uuid;
  n     bigint;
  total bigint := 0;
BEGIN
  FOR o IN SELECT id FROM public.organizations ORDER BY id LOOP
    PERFORM set_config('bastionos.org_id', o::text, true);
    SELECT count(*) INTO n FROM public.assets WHERE org_id = o;
    total := total + n;
  END LOOP;
  PERFORM set_config('bastionos.org_id', scope, true);
  RETURN total;
EXCEPTION WHEN OTHERS THEN
  PERFORM set_config('bastionos.org_id', scope, true);
  RAISE;
END
$$;

REVOKE ALL ON FUNCTION bastionos_license_asset_count() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bastionos_license_asset_count() TO bastionos_app;
