-- 0107: e-mail notifications (ADR-0157).
--
-- One SMTP relay for the whole installation, chosen in the console; its
-- password is sealed like the RADIUS secret (local key or OpenBao
-- Transit) and never read back by the API.
--
-- Each organization chooses, event by event, who gets an e-mail: the
-- person concerned (the user whose access was granted, refused or ends),
-- the reviewers of a request, the organization's administrators, named
-- members, groups and addresses. The control plane reads the events from
-- the audit chain and the pending reviews, and queues the messages in an
-- outbox sent with retries.

CREATE TABLE smtp_settings (
  id                   boolean PRIMARY KEY DEFAULT true CHECK (id),
  enabled              boolean NOT NULL DEFAULT false,
  host                 text NOT NULL DEFAULT '' CHECK (length(host) <= 253),
  port                 integer NOT NULL DEFAULT 587 CHECK (port BETWEEN 1 AND 65535),
  security             text NOT NULL DEFAULT 'starttls' CHECK (security IN ('starttls', 'tls')),
  username             text NOT NULL DEFAULT '' CHECK (length(username) <= 256),
  password_ciphertext  text CHECK (password_ciphertext <> ''),
  from_address         text NOT NULL DEFAULT '' CHECK (length(from_address) <= 254),
  from_name            text NOT NULL DEFAULT 'BastionOS' CHECK (length(from_name) BETWEEN 1 AND 64),
  language             text NOT NULL DEFAULT 'fr' CHECK (language IN ('fr', 'en')),
  updated_by           uuid REFERENCES users(id),
  updated_at           timestamptz,
  -- One control plane sends at a time (several run in HA).
  lease_owner          text CHECK (length(lease_owner) <= 128),
  lease_until          timestamptz,
  -- The relay's last failure, shown in the console.
  failing_since        timestamptz,
  last_error           text NOT NULL DEFAULT '' CHECK (length(last_error) <= 500),
  last_error_at        timestamptz,
  CHECK (NOT enabled OR (host <> '' AND from_address <> ''))
);
INSERT INTO smtp_settings (id) VALUES (true);

GRANT SELECT ON smtp_settings TO bastionos_app;
GRANT UPDATE (enabled, host, port, security, username, password_ciphertext, from_address, from_name, language, updated_by, updated_at,
  lease_owner, lease_until, failing_since, last_error, last_error_at)
  ON smtp_settings TO bastionos_app;

CREATE TABLE notification_rules (
  org_id        uuid NOT NULL REFERENCES organizations(id),
  event         text NOT NULL CHECK (event ~ '^[a-z_]{1,40}$'),
  enabled       boolean NOT NULL DEFAULT true,
  to_subject    boolean NOT NULL DEFAULT false,
  to_reviewers  boolean NOT NULL DEFAULT false,
  to_admins     boolean NOT NULL DEFAULT false,
  users         uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(users) <= 50),
  groups        uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(groups) <= 50),
  addresses     text[] NOT NULL DEFAULT '{}' CHECK (cardinality(addresses) <= 20),
  updated_by    uuid REFERENCES users(id),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, event)
);
SELECT bastionos_enable_tenant_rls('notification_rules');
GRANT SELECT, INSERT, UPDATE, DELETE ON notification_rules TO bastionos_app;

-- Where the notifier is in each organization: the last audit event read,
-- and when it last looked at the policies that start or end.
CREATE TABLE notification_cursors (
  org_id         uuid PRIMARY KEY REFERENCES organizations(id),
  audit_seq      bigint NOT NULL,
  policies_at    timestamptz NOT NULL,
  -- The last burst of failed sign-ins announced: one e-mail per burst.
  login_alert_at timestamptz
);
SELECT bastionos_enable_tenant_rls('notification_cursors');
GRANT SELECT, INSERT, UPDATE ON notification_cursors TO bastionos_app;

-- What was already announced from a table rather than the audit chain
-- (a pending review): announced once.
CREATE TABLE notification_sent (
  org_id   uuid NOT NULL REFERENCES organizations(id),
  kind     text NOT NULL CHECK (kind ~ '^[a-z_]{1,40}$'),
  ref      uuid NOT NULL,
  at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, kind, ref)
);
SELECT bastionos_enable_tenant_rls('notification_sent');
GRANT SELECT, INSERT, DELETE ON notification_sent TO bastionos_app;

CREATE TABLE mail_outbox (
  id             uuid PRIMARY KEY,
  org_id         uuid NOT NULL REFERENCES organizations(id),
  event          text NOT NULL CHECK (event ~ '^[a-z_]{1,40}$'),
  recipient      text NOT NULL CHECK (length(recipient) BETWEEN 3 AND 254),
  subject        text NOT NULL CHECK (length(subject) BETWEEN 1 AND 300),
  body           text NOT NULL CHECK (length(body) BETWEEN 1 AND 20000),
  status         text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
  attempts       integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 10),
  next_at        timestamptz NOT NULL DEFAULT now(),
  created_at     timestamptz NOT NULL DEFAULT now(),
  sent_at        timestamptz,
  error          text NOT NULL DEFAULT '' CHECK (length(error) <= 500)
);
CREATE INDEX mail_outbox_due ON mail_outbox (next_at) WHERE status = 'pending';
CREATE INDEX mail_outbox_recent ON mail_outbox (org_id, created_at DESC);
SELECT bastionos_enable_tenant_rls('mail_outbox');
GRANT SELECT, INSERT, UPDATE, DELETE ON mail_outbox TO bastionos_app;
