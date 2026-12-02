-- 0085: an installation that worked in the system organization keeps it.
--
-- Until 1.3.0 a fresh installation had only the system organization, and
-- an administrator could create assets in it. Migration 0082 then made
-- the organization `main` because no other existed, and the console opens
-- the first organization that is not the system one: upgraded from 1.1 or
-- 1.2, such an installation opened on an empty `main`, its assets out of
-- sight in the system organization (nothing was lost).
--
-- `main` is disabled here when it is the one 0082 made for nothing: the
-- system organization holds assets, and `main` holds no asset, no member
-- and no role binding. Disabled, it leaves the console's list and the
-- console opens the system organization again. An administrator can
-- enable it again from the Organizations page; nothing else touches it.
-- An installation that started using `main`, or whose system
-- organization holds no asset (every installation made from 1.3.0 on),
-- is left as it is.

UPDATE organizations o
   SET status = 'disabled', updated_at = now()
 WHERE o.slug = 'main'
   AND NOT o.is_system
   AND o.status = 'active'
   AND EXISTS (SELECT 1 FROM assets a JOIN organizations s ON s.id = a.org_id AND s.is_system)
   AND NOT EXISTS (SELECT 1 FROM assets a WHERE a.org_id = o.id)
   AND NOT EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = o.id)
   AND NOT EXISTS (SELECT 1 FROM role_bindings b WHERE b.org_id = o.id);
