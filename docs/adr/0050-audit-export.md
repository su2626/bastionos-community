# ADR-0050: Audit export to Loki, Elasticsearch, OpenSearch and Syslog

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0021](0021-audit-event-store.md) (audit events, per
  organization hash chain), [AUDIT-EXPORT](../integrations/AUDIT-EXPORT.md)

## Context

P2 asks for the audit events in the customer's log platforms (Grafana
Loki, Elasticsearch, OpenSearch, Syslog), with an exit criterion: an
outage of a destination loses nothing silently. The events are already
durable: each organization's chain in `audit_events` is gap-free, and an
event's sequence number is taken under a lock held until commit, so
numbers become visible in order.

## Decision

- **The audit table is the outbox.** No second queue: each destination
  keeps, per organization, the sequence number of the last event it
  delivered (`audit_export_cursors`). The exporter reads the events after
  it, in order, in batches of 500, sends a batch, and moves the cursor
  only once the destination accepted it. An outage only grows the backlog;
  delivery resumes where it stopped. Nothing is ever skipped: an event the
  destination does not want (another category, or recorded before the
  destination began) is passed over, never lost by a gap.
- **At least once, deduplicated by event ID.** A batch whose acknowledgement
  is lost is sent again with the same events. Elasticsearch and OpenSearch
  index each event with `create` and its ID as document ID, so a second
  delivery is a conflict the exporter treats as delivered. Each event goes
  to the index of its own month (`<index>-2026.11`), chosen by the event's
  time: a retry lands in the same index whenever it comes, where a data
  stream or a rollover alias would write it into a newer backing index and
  keep both copies (changed 2026-11-20). Loki and Syslog
  receive the envelope with its `id` for the receiver to drop duplicates.
- **Installation-level destinations.** The installation's administrators
  choose them (`installation:audit-export:write`); its auditors read them
  (`installation:audit-export:read`). A destination sends one organization's
  events or every organization's, all events or some categories (the
  search categories of the audit log). Organization administrators do not
  choose destinations: a destination is an address the control plane
  calls, and letting each tenant name one would let a tenant make the
  control plane reach inside the installation's network.
- **Formats.** The stored envelope is sent unchanged (its hash still
  verifies).
  - Loki: `POST <base>/loki/api/v1/push`, one line per event, in streams
    labelled with few values (`service_name`, `source`, `org_id`,
    `category`, `outcome`); optional `X-Scope-OrgID`.
  - Elasticsearch and OpenSearch: `POST <base>/_bulk`, `create` into the
    monthly index `<index>-YYYY.MM` (`bastionos-audit-2026.11` by default),
    with `@timestamp` added. A refused document other than a conflict fails the batch.
  - Syslog: RFC 5424 over TLS with octet-counting framing (RFC 5425);
    facility log audit, severity informational for a success and notice for
    a failure; the event's name as MSGID; ID, organization and sequence
    number as structured data (`bastionos@32473`, the documentation
    enterprise number until BastionOS has its own); the envelope as the
    message. Syslog has no acknowledgement: a batch counts as delivered
    once written and the connection closed cleanly. This is weaker than the
    HTTP platforms and is said in the console.
- **Transport security.** HTTPS for HTTP platforms (`http://` on loopback
  only, or anywhere with `BASTION_AUDIT_EXPORT_ALLOW_HTTP` for
  development); TLS 1.2 or later for Syslog; certificates always verified,
  against the destination's own certificates when given, the system's
  otherwise. No redirect is followed (it would carry the credentials
  elsewhere). Authentication: basic, bearer token or API key, the secret
  in OpenBao under the system organization, never returned.
  Amended 2026-12-10 (recette of the future 1.5.6: `postgres:5432` and
  `openbao:8200` were accepted and dialed): a destination is never a
  service of the BastionOS stack. Its names (`postgres`, `openbao`,
  `valkey`, `nats`, `seaweedfs`, `web`, the gateways, guacd, the
  modules), the hosts of the control plane's settings that point at its
  services (`BASTION_DATABASE_URL`, `BASTION_OPENBAO_ADDR`,
  `BASTION_S3_ENDPOINT`, `BASTION_DEPENDENCIES`...) and
  `BASTION_TARGET_DENY` are refused when a destination is saved (`400`),
  and the addresses they resolve to when a connection is opened. Loopback,
  link-local, unspecified and multicast addresses already were. The SMS
  gateways of ADR-0101 follow the same rule.
- **Mutual TLS** (added 2026-11-20). A destination may present a client
  certificate, over every TLS transport (HTTPS, Syslog, JetStream
  `tls://`). The chain is kept with the destination, so that the console
  shows its subject, issuer and expiry (flagged a month before), and holds
  certificates only (a key pasted with it is refused); the
  private key is kept in OpenBao (`orgs/<system>/audit-export-tls/<id>`),
  never returned, and destroyed when the certificate is removed (the
  versions up to the removed one, so that a certificate set meanwhile keeps
  its key) or the destination deleted. A certificate is accepted only with its key, valid
  now, and allowing client authentication. Setting and removing it are
  audited (subject, expiry, SHA-256 fingerprint). Migration 0055.
- **One replica at a time, retries that back off.** A lease (one minute,
  renewed after each batch) lets one control plane replica deliver to a
  destination. After a failure, the next attempt waits as long as the
  outage has lasted, from 5 s up to 5 min.
- **Health, and loss alerts.** Each destination shows its last delivery,
  events delivered, backlog, last error and since when it fails. The
  first failure and the recovery are audit events of the installation
  (`bastionos.audit.admin.audit_export.failing/v1`, `.recovered/v1`); a
  test event can be sent from the console.

## Consequences

- No event is lost by the export, within the audit retention: an event
  purged before delivery would be. Retention (EP-AUD-05) must not purge
  events a destination has not delivered, or must say so; to do when
  retention is built.
- A destination that fails for days holds a growing backlog and nothing
  else: no queue fills and no event is dropped.
- Sample dashboards and index templates: Grafana dashboards for Loki and
  Elasticsearch/OpenSearch, index templates mapping every envelope field
  for the monthly indices, deleted 432 days after creation so that a
  month's last events are kept 400 days, in `deploy/observability/audit-export`, checked
  against real servers by `templates_test.go`.
- Not done here: field-level redaction
  (the envelope holds no secret by design), OpenTelemetry. Each can come without changing the delivery.
