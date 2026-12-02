-- 0038: access relays (ADR-0043).
--
-- A relay is the Internet-facing point of entry of an organization's
-- external users. The relay entry of the central BastionOS dials out to
-- address and accepts no other key than the one whose fingerprint is
-- host_key. Nothing here is a secret: the relay's private key never
-- leaves it.
--
-- relay_links is state, not history: one row per entry replica that
-- holds a link, with when it last said so and how many users' connections
-- it carried then. key_mismatch_at is when an entry last met another key.

CREATE TABLE relays (
  id               uuid PRIMARY KEY,
  org_id           uuid NOT NULL REFERENCES organizations(id),
  name             text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,200}$' AND name = btrim(name)),
  description      text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  address          text NOT NULL CHECK (length(address) BETWEEN 3 AND 261 AND address !~ '[[:cntrl:][:space:]]'),
  host_key         text NOT NULL CHECK (host_key ~ '^SHA256:[A-Za-z0-9+/]{43}$'),
  key_mismatch_at  timestamptz,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id)
);
CREATE UNIQUE INDEX relays_name ON relays (org_id, lower(name));
SELECT bastionos_enable_tenant_rls('relays');

GRANT SELECT, DELETE ON relays TO bastionos_app;
GRANT INSERT (id, org_id, name, description, address, host_key) ON relays TO bastionos_app;
GRANT UPDATE (name, description, status, address, host_key, key_mismatch_at, updated_at) ON relays TO bastionos_app;

CREATE TABLE relay_links (
  org_id       uuid NOT NULL,
  relay_id     uuid NOT NULL,
  instance     text NOT NULL CHECK (length(instance) BETWEEN 1 AND 255 AND instance !~ '[[:cntrl:]]'),
  seen_at      timestamptz NOT NULL,
  connections  integer NOT NULL DEFAULT 0 CHECK (connections >= 0),
  PRIMARY KEY (org_id, relay_id, instance),
  FOREIGN KEY (org_id, relay_id) REFERENCES relays (org_id, id) ON DELETE CASCADE
);
SELECT bastionos_enable_tenant_rls('relay_links');

GRANT SELECT, INSERT, UPDATE, DELETE ON relay_links TO bastionos_app;
