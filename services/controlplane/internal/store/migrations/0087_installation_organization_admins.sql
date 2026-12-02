-- 0087: the installation administrators administer the installation's
-- organization.
--
-- Migration 0082 made the organization `main` on a fresh installation,
-- but the first administrator is created in the system organization only
-- (`bastionos` installer, `controlplane admin set-password`). The console
-- opens `main`, where that administrator is not a member: "Mes accès"
-- says so and the organization's own pages are empty for them.
--
-- From this version the first administrator is made a member and an
-- org_admin of the installation's organization as well. Here the same is
-- done for the installations made before: when `main` is active, is the
-- only active organization besides the system one, and has no member and
-- no role binding yet (nobody has started using it), every active user
-- holding a direct org_admin binding in the system organization becomes a
-- member and an org_admin of it. An installation whose `main` was disabled
-- by 0085, or that already gave `main` members, is left as it is.

WITH installation_org AS (
  SELECT o.id
    FROM organizations o
   WHERE o.slug = 'main'
     AND NOT o.is_system
     AND o.status = 'active'
     AND NOT EXISTS (SELECT 1 FROM organizations x WHERE NOT x.is_system AND x.status = 'active' AND x.id <> o.id)
     AND NOT EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = o.id)
     AND NOT EXISTS (SELECT 1 FROM role_bindings b WHERE b.org_id = o.id)
), installation_admins AS (
  SELECT DISTINCT b.user_id
    FROM role_bindings b
    JOIN organizations s ON s.id = b.org_id AND s.is_system
    JOIN users u ON u.id = b.user_id AND u.status = 'active'
   WHERE b.role = 'org_admin'
     AND b.user_id IS NOT NULL
), members AS (
  INSERT INTO org_members (org_id, user_id)
  SELECT o.id, a.user_id FROM installation_org o CROSS JOIN installation_admins a
  RETURNING org_id, user_id
)
INSERT INTO role_bindings (id, org_id, role, user_id)
SELECT gen_random_uuid(), m.org_id, 'org_admin', m.user_id FROM members m;
