-- 0051: audit events relayed to NATS JetStream (ADR-0061).
--
-- A new kind of audit export destination, "jetstream": the events are
-- published on bastion.audit.<org_id>.<domain>.<event> and each is
-- acknowledged by the stream that stores it. NATS credentials files
-- (user JWT and NKey seed) are a new authentication, kept in OpenBao like
-- the other secrets.

ALTER TABLE audit_destinations DROP CONSTRAINT audit_destinations_kind_check;
ALTER TABLE audit_destinations ADD CONSTRAINT audit_destinations_kind_check
  CHECK (kind IN ('loki', 'elasticsearch', 'opensearch', 'syslog', 'jetstream'));
ALTER TABLE audit_destinations DROP CONSTRAINT audit_destinations_auth_check;
ALTER TABLE audit_destinations ADD CONSTRAINT audit_destinations_auth_check
  CHECK (auth IN ('none', 'basic', 'bearer', 'api_key', 'creds'));
