-- 0037: site connectors (ADR-0042).
--
-- A connector is a program at a customer's site that dials out to the
-- central SSH gateway; the gateway reaches the assets of a zone through
-- that link. A zone is reached through a jump account (ADR-0040) or a
-- connector, one or the other.
--
-- token_hash is the SHA-256 of the connector's token, shown once;
-- token_version goes up with each new token, so that a gateway drops a
-- link opened with a previous one. host_key is the connector's own SSH
-- host key, trusted on first use, cleared by an administrator when the
-- connector is reinstalled. seen_at, seen_instance and seen_address are
-- what a gateway last reported: state, not history.

CREATE TABLE connectors (
  id             uuid PRIMARY KEY,
  org_id         uuid NOT NULL REFERENCES organizations(id),
  name           text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,200}$' AND name = btrim(name)),
  description    text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  status         text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  token_hash     bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  token_version  integer NOT NULL DEFAULT 1 CHECK (token_version >= 1),
  host_key       text CHECK (host_key IS NULL OR (length(host_key) BETWEEN 1 AND 8192 AND host_key !~ '[[:cntrl:]]')),
  seen_at        timestamptz,
  seen_instance  text CHECK (seen_instance IS NULL OR (length(seen_instance) BETWEEN 1 AND 255 AND seen_instance !~ '[[:cntrl:]]')),
  seen_address   text CHECK (seen_address IS NULL OR length(seen_address) <= 64),
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX connectors_name ON connectors (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('connectors');

GRANT SELECT, DELETE ON connectors TO bastionos_app;
GRANT INSERT (id, org_id, name, description, token_hash) ON connectors TO bastionos_app;
GRANT UPDATE (name, description, status, token_hash, token_version, host_key, seen_at, seen_instance, seen_address, updated_at)
  ON connectors TO bastionos_app;

ALTER TABLE zones ALTER COLUMN jump_account_id DROP NOT NULL,
  ADD COLUMN connector_id uuid,
  ADD FOREIGN KEY (org_id, connector_id) REFERENCES connectors (org_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT zones_one_way CHECK (num_nonnulls(jump_account_id, connector_id) = 1);
CREATE INDEX zones_connector ON zones (org_id, connector_id) WHERE connector_id IS NOT NULL;
GRANT INSERT (connector_id), UPDATE (connector_id) ON zones TO bastionos_app;

-- The connector a connection went through, kept with its history.
ALTER TABLE connections ADD COLUMN connector_id uuid,
  ADD FOREIGN KEY (org_id, connector_id) REFERENCES connectors (org_id, id);
CREATE INDEX connections_connector ON connections (org_id, connector_id) WHERE connector_id IS NOT NULL;
GRANT INSERT (connector_id) ON connections TO bastionos_app;
