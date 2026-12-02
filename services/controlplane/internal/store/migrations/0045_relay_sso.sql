-- 0045: single sign-on through an access relay (ADR-0043).
--
-- An organization opens sign-in through its relays provider by provider
-- (through_relays, off by default). The identity provider sends the
-- browser back to the relay's public name, which the organization records
-- on the relay (public_name, a host name with an optional port); the
-- callback address there is registered at the provider. A login started
-- through a relay remembers it (sso_logins.relay_id): it finishes only
-- through the same relay.
--
-- A relay's key belongs to one relay of the installation: the entry tells
-- relays apart by their key, so two declarations of the same relay (in
-- two organizations, say) would let one take the other's connections.

ALTER TABLE identity_providers ADD COLUMN through_relays boolean NOT NULL DEFAULT false;
GRANT INSERT (through_relays), UPDATE (through_relays) ON identity_providers TO bastionos_app;

ALTER TABLE relays ADD COLUMN public_name text
  CHECK (public_name IS NULL OR public_name ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$');
GRANT INSERT (public_name), UPDATE (public_name) ON relays TO bastionos_app;

ALTER TABLE sso_logins ADD COLUMN relay_id uuid;

CREATE UNIQUE INDEX relays_host_key ON relays (host_key);
