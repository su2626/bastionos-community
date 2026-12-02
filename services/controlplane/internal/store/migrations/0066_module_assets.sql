-- 0066: assets a premium module imports (ADR-0078). Infrastructure
-- Discovery reads NetBox, Proxmox or vCenter and imports what an
-- administrator selected. Each imported asset is linked to the module and
-- to the item's key in the source, so that a later import of the same item
-- updates the asset instead of creating a second one. The asset itself is
-- an ordinary asset: its accounts, policies and status stay the
-- administrators'.

CREATE TABLE module_assets (
  org_id       uuid NOT NULL REFERENCES organizations(id),
  module       text NOT NULL CHECK (module IN ('infrastructure-discovery')),
  external_key text NOT NULL CHECK (length(external_key) BETWEEN 1 AND 300 AND external_key !~ '[[:cntrl:]]'),
  asset_id     uuid NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, module, external_key),
  -- An asset comes from one item at most.
  UNIQUE (org_id, asset_id),
  -- Deleting an asset forgets where it came from: a later import creates
  -- it again.
  FOREIGN KEY (org_id, asset_id) REFERENCES assets (org_id, id) ON DELETE CASCADE
);
SELECT bastionos_enable_tenant_rls('module_assets');

GRANT SELECT ON module_assets TO bastionos_app;
GRANT INSERT (org_id, module, external_key, asset_id, created_at, updated_at) ON module_assets TO bastionos_app;
GRANT UPDATE (updated_at) ON module_assets TO bastionos_app;
