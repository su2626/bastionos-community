# ADR-0115: Deleting a directory that has synchronized

- Status: Accepted (asked by the product owner, 2026-11-30)
- Date: 2026-11-30
- Amends: [ADR-0029](0029-directory-sync.md)
- Builds on: [ADR-0030](0030-directory-login.md)

## Context

ADR-0029 let a directory be deleted only while it had never
synchronized; one that had was to be disabled instead, so that its links
and run history kept resolving. The console showed the delete button only
before the first run. In practice every directory worth keeping has run,
so a test directory, a directory replaced by another, or one added to the
wrong organization could never leave the list. The product owner reported
on 2026-11-30 that directories cannot be deleted.

The product's rule for assets and accounts is that what has served is
disabled rather than removed, so the audit trail stays whole. A directory
has served once it has run: it created users who signed in and opened
sessions, and groups that carried rights.

## Decision

`DELETE /orgs/{org}/directories/{id}` always succeeds for a caller with
`directories:write`, and answers what it did (`200`, `DirectoryDeletion`).

1. **Never synchronized** (no run, no linked user or group): the row is
   removed, as before.
2. **Synchronized: the directory is retired.** In one transaction, under
   the directory's run lock (`409 DIRECTORY_BUSY` while a run holds it):
   - the row stays, with `deleted_at` set, disabled and without a bind
     secret reference; it leaves every listing, cannot run, cannot be
     fetched, and its name is free again (the unique name index covers live
     directories only). Its runs stay in `directory_syncs`;
   - its users who are still active are disabled, their sessions revoked,
     as a run disables a departed user (`disabled_by_sync`). They are never
     deleted: their audit, sessions and recordings keep resolving. Their
     links are released (`released_at`): they no longer sign in through the
     directory, and a user has at most one live link;
   - its groups stop feeding BastionOS groups: the memberships the
     directory brought go, as when a group is unmapped; the BastionOS groups
     and their manual members stay. The group each fed is kept in
     `released_group_id`;
   - refusing to disable the last installation administrator
     (`409 LAST_ADMIN`), as runs and administrators do.
3. **The bind password is destroyed** in OpenBao in both cases.
4. **Added again, a directory takes its users and groups back.** A run of
   another directory of the same organization that reads the same
   immutable identifier, through the same `id_attribute`, links a released
   user again instead of reporting `USERNAME_TAKEN`, and enables them if
   the retirement (or an earlier run) disabled them; a released group feeds
   its former BastionOS group again instead of reporting
   `GROUP_NAME_TAKEN`. Users and groups are still never matched by name.
   A user or group another live link holds is left alone.
5. **The console** shows the delete button for every directory, says
   beforehand what deletion does (how many active users it disables), and
   asks for a second click. `Directory` carries `synchronized` and
   `active_users` for that.

Migration 0084 adds `directories.deleted_at`,
`directory_users.released_at` (the uniqueness of a user's link now covers
live links only) and `directory_groups.released_group_id`; login reads
only live links (`bastionos_user_directory`).

## Consequences

- A directory can be removed from the console whatever its past, and the
  audit trail stays whole: nothing that served is erased.
- Disabling is still there for a pause: a disabled directory keeps its
  users active and its links, and starts again where it was.
- Retired rows stay in the database. They are a handful per organization
  and hold no secret.
- Deleting a directory by mistake is recovered by adding it again with the
  same settings: users and groups come back with the first run, their
  memberships with it; manual changes made meanwhile stay.
