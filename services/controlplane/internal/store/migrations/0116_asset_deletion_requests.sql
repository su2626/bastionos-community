-- 0116: an asset is deleted on request, once somebody else approved it
-- (ADR-0165). A request outlives its asset: it names it, without a foreign
-- key.
CREATE TABLE asset_deletion_requests (
  id            uuid PRIMARY KEY,
  org_id        uuid NOT NULL REFERENCES organizations(id),
  asset_id      uuid NOT NULL,
  asset_name    text NOT NULL,
  requested_by  uuid NOT NULL REFERENCES users(id),
  reason        text NOT NULL CHECK (length(reason) BETWEEN 1 AND 1000),
  -- Whether the history goes with the asset.
  erase         boolean NOT NULL,
  status        text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'cancelled')),
  created_at    timestamptz NOT NULL,
  decided_at    timestamptz,
  decided_by    uuid REFERENCES users(id),
  comment       text NOT NULL DEFAULT '' CHECK (length(comment) <= 1000),
  -- Approved by who asked, nobody else being able to.
  self_approved boolean NOT NULL DEFAULT false,
  UNIQUE (org_id, id),
  CHECK ((status = 'pending') = (decided_at IS NULL)),
  CHECK ((status = 'pending') = (decided_by IS NULL)),
  CHECK (self_approved = (status = 'approved' AND decided_by = requested_by)),
  CHECK (status <> 'denied' OR comment <> '')
);
-- One request at a time for an asset.
CREATE UNIQUE INDEX asset_deletion_requests_pending ON asset_deletion_requests (org_id, asset_id) WHERE status = 'pending';
CREATE INDEX asset_deletion_requests_asker ON asset_deletion_requests (org_id, requested_by, id DESC);
SELECT bastionos_enable_tenant_rls('asset_deletion_requests');
GRANT SELECT, INSERT ON asset_deletion_requests TO bastionos_app;
GRANT UPDATE (status, decided_at, decided_by, comment, self_approved) ON asset_deletion_requests TO bastionos_app;

-- Disabling and re-enabling an asset has its own right, assets:disable.
-- The custom roles and the API tokens that could (assets:write) keep being
-- able to.
DO $$
DECLARE
  scope text := COALESCE(current_setting('bastionos.org_id', true), '');
  o     uuid;
BEGIN
  FOR o IN SELECT id FROM organizations ORDER BY id LOOP
    PERFORM set_config('bastionos.org_id', o::text, true);
    UPDATE custom_roles SET permissions = permissions || 'assets:disable'::text
      WHERE org_id = o AND 'assets:write' = ANY(permissions)
        AND NOT 'assets:disable' = ANY(permissions) AND cardinality(permissions) < 64;
  END LOOP;
  PERFORM set_config('bastionos.org_id', scope, true);
END
$$;
UPDATE api_tokens SET permissions = permissions || 'assets:disable'::text
  WHERE 'assets:write' = ANY(permissions)
    AND NOT 'assets:disable' = ANY(permissions) AND cardinality(permissions) < 128;
