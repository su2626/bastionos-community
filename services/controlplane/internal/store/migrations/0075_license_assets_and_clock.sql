-- 0075: the asset cap of the editions and the latest time seen (ADR-0098).
--
-- * asset_overage_since: when the assets of the bastion first exceeded the
--   license's max_assets; NULL when they do not. Seven days later adding
--   assets is refused; nothing that exists is cut. Kept when the license is
--   removed and imported again, as seat_overage_since.
-- * clock_seen_at: the latest time the control plane has seen. A clock
--   more than a day behind it means the clock was moved back: the license
--   then counts as expired until the clock catches up.

ALTER TABLE installation_license
  ADD COLUMN asset_overage_since timestamptz,
  ADD COLUMN clock_seen_at timestamptz;

GRANT UPDATE (asset_overage_since, clock_seen_at) ON installation_license TO bastionos_app;
