-- 0044: sessions and connections that came through an access relay
-- (ADR-0043).
--
-- A session opened through a relay is marked with it for its whole life,
-- and so is each connection it opens. The relay's organization is looked up
-- before any organization is selected, at sign-in: bastionos_relay_org
-- reads one relay, through a SELECT-only policy that shows the single
-- relay named in a transaction setting, and returns its organization while
-- the relay and the organization are active.

ALTER TABLE sessions ADD COLUMN relay_id uuid;
GRANT INSERT (relay_id) ON sessions TO bastionos_app;

ALTER TABLE connections ADD COLUMN relay_id uuid;
GRANT INSERT (relay_id) ON connections TO bastionos_app;

CREATE POLICY relay_lookup ON relays FOR SELECT
  USING (id = NULLIF(current_setting('bastionos.relay_lookup', true), '')::uuid);

CREATE FUNCTION bastionos_relay_org(p_relay uuid) RETURNS uuid
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
DECLARE
  v_org uuid;
BEGIN
  PERFORM set_config('bastionos.relay_lookup', p_relay::text, true);
  SELECT r.org_id INTO v_org FROM relays r
    JOIN organizations o ON o.id = r.org_id AND o.status = 'active'
    WHERE r.id = p_relay AND r.status = 'active';
  PERFORM set_config('bastionos.relay_lookup', '', true);
  RETURN v_org;
END
$$;
