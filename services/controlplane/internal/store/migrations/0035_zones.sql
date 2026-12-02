-- 0035: zones and their jump hosts (EP-SSH-09, ADR-0040).
--
-- A zone groups assets that the gateways cannot reach directly. A
-- connection to an asset of a zone goes through the zone's jump account:
-- the gateway opens SSH to the jump host as that account, then opens the
-- connection to the asset through it (a direct-tcpip channel). One hop
-- only: an asset in a zone cannot be a jump host, and a jump host is in no
-- zone (checked in code, under locks, package inventory).
--
-- A zone with assets cannot be deleted, nor can an account that a zone or
-- a connection uses as its jump (foreign keys, RESTRICT).

CREATE TABLE zones (
  id               uuid PRIMARY KEY,
  org_id           uuid NOT NULL REFERENCES organizations(id),
  name             text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,200}$' AND name = btrim(name)),
  description      text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  jump_account_id  uuid NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, jump_account_id) REFERENCES accounts (org_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX zones_name ON zones (org_id, lower(name));
CREATE INDEX zones_jump_account ON zones (org_id, jump_account_id);
SELECT bastionos_enable_tenant_rls('zones');

GRANT SELECT, DELETE ON zones TO bastionos_app;
GRANT INSERT (id, org_id, name, description, jump_account_id) ON zones TO bastionos_app;
GRANT UPDATE (name, description, jump_account_id, updated_at) ON zones TO bastionos_app;

ALTER TABLE assets ADD COLUMN zone_id uuid,
  ADD FOREIGN KEY (org_id, zone_id) REFERENCES zones (org_id, id) ON DELETE RESTRICT;
CREATE INDEX assets_zone ON assets (org_id, zone_id) WHERE zone_id IS NOT NULL;
GRANT INSERT (zone_id), UPDATE (zone_id) ON assets TO bastionos_app;

-- The jump account a connection went through, kept with its history.
ALTER TABLE connections ADD COLUMN jump_account_id uuid,
  ADD FOREIGN KEY (org_id, jump_account_id) REFERENCES accounts (org_id, id);
CREATE INDEX connections_jump_account ON connections (org_id, jump_account_id) WHERE jump_account_id IS NOT NULL;
GRANT INSERT (jump_account_id) ON connections TO bastionos_app;
