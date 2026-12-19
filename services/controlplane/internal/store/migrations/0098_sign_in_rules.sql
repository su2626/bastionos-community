-- 0098: sign-in rules (ADR-0137).
--
-- Installation-wide rules on the sign-in itself: who, from which
-- networks, at which hours and with which client a sign-in is allowed,
-- refused or held until a reviewer confirms it. The active rules are tried
-- in priority order; the first that matches decides, none allows.
--
-- A review keeps the rule's name and reviewers as they were when the
-- sign-in was held. The session waiting for it names it
-- (sessions.sign_in_review_id) and reaches nothing until it is approved.

CREATE TABLE sign_in_rules (
  id              uuid PRIMARY KEY,
  name            text NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
  description     text NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
  status          text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  priority        integer NOT NULL DEFAULT 50 CHECK (priority BETWEEN 1 AND 1000),
  -- Who: every user, or the users and groups (of any organization) named.
  all_users       boolean NOT NULL DEFAULT false,
  users           uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(users) <= 100),
  groups          uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(groups) <= 100),
  -- Conditions; empty matches everything.
  clients         text[] NOT NULL DEFAULT '{}' CHECK (clients <@ ARRAY['console', 'ssh']::text[]),
  source_cidrs    cidr[] NOT NULL DEFAULT '{}' CHECK (cardinality(source_cidrs) <= 50),
  time_zone       text NOT NULL DEFAULT 'UTC' CHECK (length(time_zone) BETWEEN 1 AND 64),
  schedule        jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(schedule) = 'array' AND jsonb_array_length(schedule) <= 28),
  action          text NOT NULL CHECK (action IN ('allow', 'deny', 'review')),
  reviewers       uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(reviewers) <= 50),
  review_minutes  integer NOT NULL DEFAULT 5 CHECK (review_minutes BETWEEN 1 AND 30),
  version         integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  CHECK (all_users OR cardinality(users) + cardinality(groups) > 0),
  CHECK ((action = 'review') = (cardinality(reviewers) > 0))
);
CREATE UNIQUE INDEX sign_in_rules_name ON sign_in_rules (lower(name));
CREATE INDEX sign_in_rules_order ON sign_in_rules (priority, created_at, id) WHERE status = 'active';

GRANT SELECT, DELETE ON sign_in_rules TO bastionos_app;
GRANT INSERT (id, name, description, status, priority, all_users, users, groups, clients, source_cidrs, time_zone, schedule,
  action, reviewers, review_minutes, created_at, updated_at) ON sign_in_rules TO bastionos_app;
GRANT UPDATE (name, description, status, priority, all_users, users, groups, clients, source_cidrs, time_zone, schedule,
  action, reviewers, review_minutes, version, updated_at) ON sign_in_rules TO bastionos_app;

CREATE TABLE sign_in_reviews (
  id              uuid PRIMARY KEY,
  user_id         uuid NOT NULL REFERENCES users(id),
  -- The rule as it was, and its reviewers then.
  rule_id         uuid NOT NULL,
  rule_name       text NOT NULL CHECK (length(rule_name) BETWEEN 1 AND 128),
  reviewers       uuid[] NOT NULL CHECK (cardinality(reviewers) BETWEEN 1 AND 50),
  client          text NOT NULL CHECK (client IN ('console', 'ssh')),
  client_address  text NOT NULL DEFAULT '' CHECK (length(client_address) <= 64),
  user_agent      text NOT NULL DEFAULT '' CHECK (length(user_agent) <= 512),
  method          text NOT NULL CHECK (length(method) BETWEEN 1 AND 32),
  status          text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  decided_at      timestamptz,
  decided_by      uuid REFERENCES users(id),
  comment         text NOT NULL DEFAULT '' CHECK (length(comment) <= 1000),
  CHECK (expires_at > created_at),
  CHECK ((status = 'pending') = (decided_at IS NULL)),
  CHECK ((status IN ('approved', 'denied')) = (decided_by IS NOT NULL)),
  CHECK (decided_by IS NULL OR decided_by <> user_id)
);
CREATE INDEX sign_in_reviews_recent ON sign_in_reviews (created_at DESC, id DESC);
CREATE INDEX sign_in_reviews_pending ON sign_in_reviews (expires_at) WHERE status = 'pending';

GRANT SELECT ON sign_in_reviews TO bastionos_app;
GRANT INSERT (id, user_id, rule_id, rule_name, reviewers, client, client_address, user_agent, method, created_at, expires_at)
  ON sign_in_reviews TO bastionos_app;
GRANT UPDATE (status, decided_at, decided_by, comment) ON sign_in_reviews TO bastionos_app;

ALTER TABLE sessions ADD COLUMN sign_in_review_id uuid REFERENCES sign_in_reviews(id);
GRANT INSERT (sign_in_review_id) ON sessions TO bastionos_app;
GRANT UPDATE (sign_in_review_id) ON sessions TO bastionos_app;
