-- 0064: commands held for a review (ADR-0076). A command policy whose
-- action is review holds the SSH commands it matches until one of its
-- reviewers approves them: the SSH gateway asks the control plane and
-- waits, at most review_minutes. Denied, expired or unanswered, the
-- command never runs.

ALTER TABLE command_policies DROP CONSTRAINT command_policies_action_check;
ALTER TABLE command_policies
  ADD CONSTRAINT command_policies_action_check CHECK (action IN ('allow', 'deny', 'alert', 'review')),
  -- Who may approve: members named, or the members of the groups named.
  -- Users who leave the organization stay listed but can no longer
  -- decide.
  ADD COLUMN review_users uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(review_users) <= 50),
  ADD COLUMN review_groups uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(review_groups) <= 50),
  ADD COLUMN review_minutes integer NOT NULL DEFAULT 5 CHECK (review_minutes BETWEEN 1 AND 30),
  -- A review needs a reviewer, and only the SSH gateway can hold a
  -- command; other actions name no reviewer.
  ADD CONSTRAINT command_policies_review CHECK (
    CASE WHEN action = 'review'
      THEN cardinality(review_users) + cardinality(review_groups) > 0 AND protocols = '{ssh}'
      ELSE cardinality(review_users) + cardinality(review_groups) = 0
    END);

GRANT INSERT (review_users, review_groups, review_minutes) ON command_policies TO bastionos_app;
GRANT UPDATE (review_users, review_groups, review_minutes) ON command_policies TO bastionos_app;

CREATE TABLE command_reviews (
  id               uuid PRIMARY KEY,
  org_id           uuid NOT NULL REFERENCES organizations(id),
  connection_id    uuid NOT NULL,
  channel          integer NOT NULL CHECK (channel BETWEEN 1 AND 10000),
  source           text NOT NULL CHECK (source IN ('exec', 'terminal')),
  command          text NOT NULL CHECK (length(command) BETWEEN 1 AND 4096),
  redacted         boolean NOT NULL DEFAULT false,
  -- Who asked: the connection's user.
  user_id          uuid NOT NULL REFERENCES users(id),
  -- Invitees of a shared connection who typed in the line: like the
  -- user, none of them may approve it.
  typed_by         uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(typed_by) <= 16),
  -- The policy as it was, and its reviewers then: a later change of the
  -- policy does not change who decides a pending review.
  policy_id        uuid NOT NULL,
  policy_name      text NOT NULL CHECK (length(policy_name) BETWEEN 1 AND 128),
  policy_version   integer NOT NULL CHECK (policy_version >= 1),
  review_users     uuid[] NOT NULL,
  review_groups    uuid[] NOT NULL,
  status           text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
  created_at       timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  decided_at       timestamptz,
  decided_by       uuid REFERENCES users(id),
  comment          text NOT NULL DEFAULT '' CHECK (length(comment) <= 1000),
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, connection_id) REFERENCES connections (org_id, id),
  CHECK (expires_at > created_at),
  CHECK ((status = 'pending') = (decided_at IS NULL)),
  CHECK ((status IN ('approved', 'denied')) = (decided_by IS NOT NULL))
);
CREATE INDEX command_reviews_recent ON command_reviews (org_id, created_at DESC, id DESC);
CREATE INDEX command_reviews_pending ON command_reviews (org_id, expires_at) WHERE status = 'pending';
CREATE INDEX command_reviews_connection ON command_reviews (org_id, connection_id);
SELECT bastionos_enable_tenant_rls('command_reviews');

GRANT SELECT ON command_reviews TO bastionos_app;
GRANT INSERT (id, org_id, connection_id, channel, source, command, redacted, user_id, typed_by, policy_id, policy_name, policy_version,
  review_users, review_groups, created_at, expires_at) ON command_reviews TO bastionos_app;
GRANT UPDATE (status, decided_at, decided_by, comment) ON command_reviews TO bastionos_app;

-- A recorded command a review policy matched names its review; without
-- one (a gateway that cannot hold commands), it was refused.
ALTER TABLE commands DROP CONSTRAINT commands_policy_action_check;
ALTER TABLE commands
  ADD CONSTRAINT commands_policy_action_check CHECK (policy_action IN ('allow', 'deny', 'alert', 'review')),
  ADD COLUMN review_id uuid,
  ADD CONSTRAINT commands_review FOREIGN KEY (org_id, review_id) REFERENCES command_reviews (org_id, id),
  ADD CONSTRAINT commands_review_policy CHECK (review_id IS NULL OR policy_action = 'review');
GRANT INSERT (review_id) ON commands TO bastionos_app;
