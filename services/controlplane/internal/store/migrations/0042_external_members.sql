-- 0042: external members (ADR-0043).
--
-- An external member is a member of an organization who may sign in
-- through the organization's access relays. An external member holds no
-- role: binding a role to one directly, or marking a member who holds one,
-- is refused, and roles that would come through a group are ignored for
-- them. Members are internal unless marked.

ALTER TABLE org_members ADD COLUMN external boolean NOT NULL DEFAULT false;

GRANT UPDATE (external) ON org_members TO bastionos_app;
