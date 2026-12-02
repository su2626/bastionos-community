-- 0065: password rotations a premium module asks for (ADR-0077). Secrets
-- Autopilot schedules rotations; for each one due it asks the core, which
-- writes the new password as a pending version and records a rotation
-- that names the module and the module's reference (its schedule run).
-- No ticket and no browser: an SSH gateway claims the rotation, the
-- access decision is made for the user it runs as, and the gateway
-- changes the password as for a manual rotation (ADR-0070).

ALTER TABLE account_rotations
  ADD COLUMN module text CHECK (module IN ('secrets-autopilot')),
  ADD COLUMN reference text CHECK (length(reference) BETWEEN 1 AND 128),
  ADD CONSTRAINT account_rotations_module CHECK ((module IS NULL) = (reference IS NULL));
GRANT INSERT (module, reference) ON account_rotations TO bastionos_app;

-- Rotations waiting for a gateway, oldest first.
CREATE INDEX account_rotations_queued ON account_rotations (created_at, id)
  WHERE status = 'pending' AND module IS NOT NULL;

-- A gateway's claim looks across organizations for the oldest waiting
-- rotation. Row-level security shows a system transaction no tenant row,
-- so this function, the only reader of the setting, shows it the waiting
-- module rotations, and only their organization, ID and age.
CREATE POLICY rotation_queue ON account_rotations FOR SELECT
  USING (current_setting('bastionos.rotation_queue', true) = 'on' AND status = 'pending' AND module IS NOT NULL);

CREATE FUNCTION bastionos_queued_rotations(p_limit integer)
  RETURNS TABLE (org_id uuid, id uuid, created_at timestamptz)
  LANGUAGE plpgsql SET search_path = pg_catalog, public AS
$$
BEGIN
  PERFORM set_config('bastionos.rotation_queue', 'on', true);
  RETURN QUERY SELECT r.org_id, r.id, r.created_at FROM account_rotations r
    WHERE r.status = 'pending' AND r.module IS NOT NULL
    ORDER BY r.created_at, r.id LIMIT least(greatest(p_limit, 1), 100);
  PERFORM set_config('bastionos.rotation_queue', '', true);
END
$$;
GRANT EXECUTE ON FUNCTION bastionos_queued_rotations(integer) TO bastionos_app;
