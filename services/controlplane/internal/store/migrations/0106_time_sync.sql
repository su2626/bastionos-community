-- 0106: the hosts' clock, chosen in the console (ADR-0156).
--
-- One row of settings for the whole installation: "host" leaves each
-- machine's time synchronization as it is (the default, and what every
-- installation had before); "pools" and "servers" name the NTP sources
-- that every host of the installation uses, public pools or the
-- customer's own servers. The control plane never touches the host: the
-- `bastionos` command on each host reads these settings, writes chrony's
-- or systemd-timesyncd's configuration, and reports back what the host's
-- daemon says, one row per host.

CREATE TABLE time_sync_settings (
  id          boolean PRIMARY KEY DEFAULT true CHECK (id),
  mode        text NOT NULL DEFAULT 'host' CHECK (mode IN ('host', 'pools', 'servers')),
  sources     text[] NOT NULL DEFAULT '{}'
              CHECK (cardinality(sources) <= 10 AND array_position(sources, NULL) IS NULL),
  updated_by  uuid REFERENCES users(id),
  updated_at  timestamptz,
  CHECK ((mode = 'host') = (cardinality(sources) = 0))
);
INSERT INTO time_sync_settings (id) VALUES (true);

GRANT SELECT ON time_sync_settings TO bastionos_app;
GRANT UPDATE (mode, sources, updated_by, updated_at) ON time_sync_settings TO bastionos_app;

CREATE TABLE time_sync_hosts (
  node          text PRIMARY KEY CHECK (node ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'),
  reported_at   timestamptz NOT NULL,
  daemon        text NOT NULL CHECK (daemon IN ('chrony', 'timesyncd', 'none')),
  managed       boolean NOT NULL,
  synchronized  boolean NOT NULL,
  source        text NOT NULL DEFAULT '' CHECK (length(source) <= 255),
  offset_ms     double precision,
  error         text NOT NULL DEFAULT '' CHECK (length(error) <= 500)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON time_sync_hosts TO bastionos_app;
