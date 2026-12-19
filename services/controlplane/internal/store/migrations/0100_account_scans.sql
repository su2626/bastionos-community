-- 0100: account scans a premium module asks for (ADR-0140).
--
-- Infrastructure Discovery asks the core to list the local accounts of a
-- host, as a member and through one of the host's accounts. The core
-- decides the connection for that member, as for a scheduled rotation
-- (ADR-0077): no ticket and no browser. An SSH gateway claims the scan,
-- signs in, reads the host's account database with a fixed read-only
-- command and reports what it found: names, IDs, shells, groups, never a
-- password or a key. The module reads the result; it never receives the
-- credential used.

CREATE TABLE account_scans (
  id            uuid PRIMARY KEY,
  org_id        uuid NOT NULL REFERENCES organizations(id),
  -- The account the gateway signs in with, and its asset.
  account_id    uuid NOT NULL,
  asset_id      uuid NOT NULL,
  requested_by  uuid NOT NULL REFERENCES users(id),
  module        text NOT NULL CHECK (module IN ('infrastructure-discovery')),
  reference     text NOT NULL CHECK (length(reference) BETWEEN 1 AND 128),
  -- pending: waiting for a gateway; running: a gateway claimed it.
  status        text NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed')),
  connection_id uuid,
  reason        text CHECK (length(reason) <= 64),
  -- What the host lists: [{username, uid, gid, home, shell, groups,
  -- login, privileged, system}], at most 5000 entries.
  found         jsonb,
  created_at    timestamptz NOT NULL,
  started_at    timestamptz,
  ended_at      timestamptz,
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id) ON DELETE CASCADE,
  CHECK ((status = 'pending') = (started_at IS NULL)),
  CHECK ((status IN ('pending', 'running')) = (ended_at IS NULL)),
  CHECK ((status = 'succeeded') = (found IS NOT NULL))
);
-- One scan at a time per account.
CREATE UNIQUE INDEX account_scans_open ON account_scans (org_id, account_id) WHERE status IN ('pending', 'running');
CREATE INDEX account_scans_connection ON account_scans (org_id, connection_id) WHERE connection_id IS NOT NULL;
CREATE INDEX account_scans_queued ON account_scans (created_at, id) WHERE status = 'pending';
CREATE INDEX account_scans_ended ON account_scans (ended_at) WHERE ended_at IS NOT NULL;
SELECT bastionos_enable_tenant_rls('account_scans');

GRANT SELECT, INSERT, DELETE ON account_scans TO bastionos_app;
GRANT UPDATE (status, connection_id, reason, found, started_at, ended_at) ON account_scans TO bastionos_app;

-- A gateway's claim looks across organizations for the oldest waiting
-- scan, as for rotations (migration 0065): only this function sets the
-- setting, and it shows the waiting scans' organization, ID and age.
CREATE POLICY account_scan_queue ON account_scans FOR SELECT
  USING (current_setting('bastionos.account_scan_queue', true) = 'on' AND status = 'pending');

CREATE FUNCTION bastionos_queued_account_scans(p_limit integer)
  RETURNS TABLE (org_id uuid, id uuid, created_at timestamptz)
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
BEGIN
  PERFORM set_config('bastionos.account_scan_queue', 'on', true);
  RETURN QUERY SELECT s.org_id, s.id, s.created_at FROM account_scans s
    WHERE s.status = 'pending'
    ORDER BY s.created_at, s.id LIMIT least(greatest(p_limit, 1), 100);
  PERFORM set_config('bastionos.account_scan_queue', '', true);
END
$$;
GRANT EXECUTE ON FUNCTION bastionos_queued_account_scans(integer) TO bastionos_app;
