-- 0099: a reviewer's confirmation at each connection to an asset
-- (ADR-0138). An allow policy may name reviewers: a connection it grants
-- opens only once one of them confirms it. One confirmation opens one
-- connection: a terminal ticket, a launch code, a database token, or an
-- SSH sign-in through the gateway.

ALTER TABLE access_policies
  ADD COLUMN confirm_users uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(confirm_users) <= 50),
  ADD COLUMN confirm_groups uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(confirm_groups) <= 50),
  -- 0: no confirmation; else the longest wait, in minutes.
  ADD COLUMN confirm_minutes integer NOT NULL DEFAULT 0 CHECK (confirm_minutes BETWEEN 0 AND 30),
  ADD CONSTRAINT access_policies_confirm CHECK (
    CASE WHEN confirm_minutes > 0
      THEN effect = 'allow' AND cardinality(confirm_users) + cardinality(confirm_groups) > 0
      ELSE cardinality(confirm_users) + cardinality(confirm_groups) = 0
    END);
GRANT INSERT (confirm_users, confirm_groups, confirm_minutes) ON access_policies TO bastionos_app;
GRANT UPDATE (confirm_users, confirm_groups, confirm_minutes) ON access_policies TO bastionos_app;

CREATE TABLE connection_reviews (
  id               uuid PRIMARY KEY,
  org_id           uuid NOT NULL REFERENCES organizations(id),
  user_id          uuid NOT NULL REFERENCES users(id),
  -- The console or SSH session that asked: only it may use the
  -- confirmation.
  session_id       uuid NOT NULL,
  account_id       uuid NOT NULL,
  protocol         text NOT NULL CHECK (length(protocol) BETWEEN 1 AND 20),
  client_address   text NOT NULL DEFAULT '' CHECK (length(client_address) <= 64),
  -- The policies that asked for it and their reviewers then.
  policy_ids       uuid[] NOT NULL CHECK (cardinality(policy_ids) BETWEEN 1 AND 100),
  review_users     uuid[] NOT NULL,
  review_groups    uuid[] NOT NULL,
  status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
  created_at       timestamptz NOT NULL,
  expires_at       timestamptz NOT NULL,
  decided_at       timestamptz,
  decided_by       uuid REFERENCES users(id),
  comment          text NOT NULL DEFAULT '' CHECK (length(comment) <= 1000),
  -- When the confirmation opened its connection: once only.
  used_at          timestamptz,
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, account_id) REFERENCES accounts (org_id, id),
  CHECK (expires_at > created_at),
  CHECK ((status = 'pending') = (decided_at IS NULL)),
  CHECK ((status IN ('approved', 'denied')) = (decided_by IS NOT NULL)),
  CHECK (decided_by IS NULL OR decided_by <> user_id),
  CHECK (used_at IS NULL OR status = 'approved')
);
CREATE INDEX connection_reviews_recent ON connection_reviews (org_id, created_at DESC, id DESC);
CREATE INDEX connection_reviews_pending ON connection_reviews (org_id, expires_at) WHERE status = 'pending';
CREATE INDEX connection_reviews_asker ON connection_reviews (org_id, user_id, session_id, account_id);
SELECT bastionos_enable_tenant_rls('connection_reviews');

GRANT SELECT ON connection_reviews TO bastionos_app;
GRANT INSERT (id, org_id, user_id, session_id, account_id, protocol, client_address, policy_ids, review_users, review_groups,
  created_at, expires_at) ON connection_reviews TO bastionos_app;
GRANT UPDATE (status, decided_at, decided_by, comment, used_at) ON connection_reviews TO bastionos_app;

-- What a confirmation opened: the ticket, code or token carries it to
-- the gateway, which then asks for no other.
ALTER TABLE terminal_tickets ADD COLUMN confirmed boolean NOT NULL DEFAULT false;
ALTER TABLE launch_codes ADD COLUMN confirmed boolean NOT NULL DEFAULT false;
ALTER TABLE database_tokens ADD COLUMN confirmed boolean NOT NULL DEFAULT false;
