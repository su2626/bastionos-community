-- 0086: which deactivation a directory synchronization owns (PT3-DIRSYNC-01).
--
-- disabled_by_sync said that the synchronization had disabled the user,
-- but an administrator's change of status never cleared it: a user the
-- sync once disabled, enabled again and later disabled by an
-- administrator for cause came back at the next run. sync_disabled_at
-- holds users.disabled_at as the synchronization wrote it; the sync
-- enables a user again only while the two are equal, that is while no one
-- changed the status since.

ALTER TABLE directory_users ADD COLUMN sync_disabled_at timestamptz;
GRANT UPDATE (sync_disabled_at) ON directory_users TO bastionos_app;

-- Links the synchronization disabled keep their meaning (see 0014 for
-- lifting forced row-level security during a backfill).
ALTER TABLE directory_users NO FORCE ROW LEVEL SECURITY;
UPDATE directory_users l SET sync_disabled_at = u.disabled_at
  FROM users u WHERE u.id = l.user_id AND l.disabled_by_sync AND u.status = 'disabled';
ALTER TABLE directory_users FORCE ROW LEVEL SECURITY;
