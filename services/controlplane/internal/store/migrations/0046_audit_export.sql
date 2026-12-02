-- 0046: audit export (ADR-0050).
--
-- The installation's administrators send the audit events to Loki,
-- Elasticsearch, OpenSearch or a Syslog server. A destination receives
-- one organization's events or every organization's (source_org NULL). The
-- events themselves are the outbox: they stay in audit_events, and each
-- destination keeps, per organization, the sequence number of the last
-- event it delivered (audit_export_cursors). An organization's chain is
-- gap-free and its numbers are taken in commit order, so nothing is
-- skipped and an outage only grows the backlog. Delivery is at least
-- once; the event ID is the deduplication key.
--
-- The secret of a destination (password, token, API key) is in OpenBao;
-- secret_ref only says there is one. A lease lets one control plane
-- replica deliver to a destination at a time.
--
-- These are installation tables, read and written in the system scope
-- by the installation's administrators and the exporter: the organization
-- a destination or a cursor names is the source of the events, not an
-- owner, hence source_org rather than a tenant org_id.

CREATE TABLE audit_destinations (
  id                uuid PRIMARY KEY,
  name              text NOT NULL CHECK (name ~ '^[^[:cntrl:]]{1,200}$' AND name = btrim(name)),
  kind              text NOT NULL CHECK (kind IN ('loki', 'elasticsearch', 'opensearch', 'syslog')),
  endpoint          text NOT NULL CHECK (length(endpoint) BETWEEN 3 AND 2048 AND endpoint !~ '[[:cntrl:][:space:]]'),
  source_org        uuid REFERENCES organizations(id),
  categories        text[] NOT NULL DEFAULT '{}' CHECK (cardinality(categories) <= 16),
  auth              text NOT NULL DEFAULT 'none' CHECK (auth IN ('none', 'basic', 'bearer', 'api_key')),
  username          text NOT NULL DEFAULT '' CHECK (length(username) <= 256 AND username !~ '[[:cntrl:]]'),
  secret_ref        text,
  tenant            text NOT NULL DEFAULT '' CHECK (length(tenant) <= 256 AND tenant !~ '[[:cntrl:]]'),
  index_name        text NOT NULL DEFAULT '' CHECK (index_name ~ '^([a-z0-9][a-z0-9._-]{0,254})?$'),
  ca_pem            text NOT NULL DEFAULT '' CHECK (length(ca_pem) <= 65536),
  status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  start_at          timestamptz NOT NULL,
  lease_owner       text,
  lease_until       timestamptz,
  last_delivery_at  timestamptz,
  last_error        text NOT NULL DEFAULT '' CHECK (length(last_error) <= 1000),
  last_error_at     timestamptz,
  failing_since     timestamptz,
  delivered         bigint NOT NULL DEFAULT 0 CHECK (delivered >= 0),
  backlog           bigint NOT NULL DEFAULT 0 CHECK (backlog >= 0),
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX audit_destinations_name ON audit_destinations (lower(name));

GRANT SELECT, INSERT, UPDATE, DELETE ON audit_destinations TO bastionos_app;

CREATE TABLE audit_export_cursors (
  destination_id  uuid NOT NULL REFERENCES audit_destinations(id) ON DELETE CASCADE,
  source_org      uuid NOT NULL REFERENCES organizations(id),
  seq             bigint NOT NULL CHECK (seq >= 0),
  PRIMARY KEY (destination_id, source_org)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON audit_export_cursors TO bastionos_app;
