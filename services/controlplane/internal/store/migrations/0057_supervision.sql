-- 0057: supervision scopes (ADR-0069).
--
-- A supervision link says that a supervisor (a member, or every member of
-- a group) oversees a member, the members of a group, or the whole
-- organization. Links chain: who oversees a supervisor also oversees
-- everyone that supervisor oversees, at any depth. The scope decides whose
-- sessions, commands and recordings a holder of the session permissions
-- sees, watches or ends, unless their role is organization-wide
-- (org_admin, org_auditor) or installation-wide; the permissions still
-- decide what they may do (package authz).
--
-- Removing a member removes their links (cascade); groups are disabled,
-- not deleted, and a disabled group neither supervises nor is overseen.

CREATE TABLE supervision_links (
  id                  uuid PRIMARY KEY,
  org_id              uuid NOT NULL REFERENCES organizations(id),
  supervisor_user_id  uuid,
  supervisor_group_id uuid,
  user_id             uuid,
  group_id            uuid,
  whole_org           boolean NOT NULL DEFAULT false,
  created_at          timestamptz NOT NULL DEFAULT now(),
  created_by          uuid REFERENCES users(id),
  UNIQUE (org_id, id),
  CONSTRAINT supervision_links_one_supervisor CHECK ((supervisor_user_id IS NULL) <> (supervisor_group_id IS NULL)),
  CONSTRAINT supervision_links_one_target CHECK (num_nonnulls(user_id, group_id) + whole_org::int = 1),
  -- NULL (the other kind of supervisor or target) passes.
  CONSTRAINT supervision_links_not_self CHECK (supervisor_user_id <> user_id AND supervisor_group_id <> group_id),
  FOREIGN KEY (org_id, supervisor_user_id) REFERENCES org_members (org_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, supervisor_group_id) REFERENCES groups (org_id, id),
  FOREIGN KEY (org_id, user_id) REFERENCES org_members (org_id, user_id) ON DELETE CASCADE,
  FOREIGN KEY (org_id, group_id) REFERENCES groups (org_id, id)
);
-- One link per supervisor and target. User and group IDs never collide
-- (random), and the nil UUID stands for the whole organization.
CREATE UNIQUE INDEX supervision_links_pair ON supervision_links (org_id,
  COALESCE(supervisor_user_id, supervisor_group_id),
  COALESCE(user_id, group_id, '00000000-0000-0000-0000-000000000000'::uuid));
CREATE INDEX supervision_links_supervisor_user ON supervision_links (org_id, supervisor_user_id) WHERE supervisor_user_id IS NOT NULL;
CREATE INDEX supervision_links_supervisor_group ON supervision_links (org_id, supervisor_group_id) WHERE supervisor_group_id IS NOT NULL;
SELECT bastionos_enable_tenant_rls('supervision_links');

GRANT SELECT, DELETE ON supervision_links TO bastionos_app;
GRANT INSERT (id, org_id, supervisor_user_id, supervisor_group_id, user_id, group_id, whole_org, created_by)
  ON supervision_links TO bastionos_app;
