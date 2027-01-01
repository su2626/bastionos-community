# ADR-0029: LDAP and Active Directory synchronization, linked by immutable identifier, applied as a diff

- Status: Accepted (2026-11-18)
- Date: 2026-11-18
- Amends: [ADR-0018](0018-customer-managed-openbao.md) (the control plane reads one kind of secret itself)
- Amended by: [ADR-0115](0115-deleting-a-directory.md) (a directory that has synchronized is retired when deleted, no longer kept)

## Context

Customers keep their people in Active Directory or OpenLDAP. The
specification (docs/features/IAM-SSO-AD-SYNC.md) asks for users and groups
synchronized from it, never linked by name, with manual grants kept apart,
disabled accounts losing access, and a sync outage that does not turn into
a mass lockout. The product owner asked that every screen work with
hundreds of users and groups.

## Decision

- **A directory belongs to an organization** (`directories`): URL, TLS,
  bind DN, base DNs, filters, attribute names, a flavor (Active Directory
  or OpenLDAP) that sets the defaults, and a schedule (0, or 15 to 1440
  minutes). TLS is mandatory by construction (`ldaps://`, or `ldap://`
  with StartTLS); a CA bundle may pin the trust, otherwise the system's
  roots apply; the host name is always checked.
- **The bind password is stored in OpenBao** at
  `orgs/<org>/directories/<id>` and the row keeps only its reference. The
  control plane **reads** it to bind: unlike account secrets, which go to
  the gateways response-wrapped and are never read by the control plane,
  the sync runs in the control plane. The shipped policy already grants
  read on `orgs/*`; no path is added. An empty password is refused, so a
  run never makes an unauthenticated bind.
- **Users are linked by the directory's immutable identifier**
  (`entryUUID`, `objectGUID` formatted as a GUID) in `directory_users`. A
  new directory user whose username is taken is a recorded conflict, never
  a link. A user belongs to one directory at most.
- **Names** (amended 2026-12-30). Usernames and group names are ASCII here:
  accented Latin letters lose their accents ("Hélène" is `helene`, "Équipe
  réseau" is `Equipe reseau`), as Active Directory itself compares account
  names. Two entries that then have one name are a conflict. A group already
  brought in keeps its name. A user renamed in the directory is renamed here
  at the next run, unless the new name is taken (`USERNAME_CHANGED`); the
  application cannot write a username otherwise
  (`bastionos_rename_directory_user`, migration 0113).
- **Bind account and address** (amended 2026-12-30). With Active Directory,
  the bind account may be written `user@domain` or `DOMAIN\user`.
  `BASTION_DIRECTORY_HOSTS` (`name=address`, separated by commas) gives the
  address of servers that DNS does not know where the control plane runs;
  the certificate is still checked against the name.
- **A run is a diff.** It reads the scope (paged searches; Active
  Directory's ranged `member` values followed), loads what BastionOS holds,
  computes a plan (a pure function, unit-tested), and applies it in one
  transaction that also records the run: create and link users, refresh
  names and e-mails, disable users gone or disabled in the directory
  (sessions revoked), enable again only those the sync had disabled, link
  and create groups, add and remove memberships.
- **Directory memberships are rows of source `directory`.** A run never
  touches a manual membership; unmapping a group removes only the
  directory rows it brought.
- **Groups.** Each directory group in scope is linked
  (`directory_groups`). With `create_groups`, one without a BastionOS group
  gets one of its name; a name already used by a BastionOS group is a
  conflict, and an administrator maps it by hand. Nested groups are
  followed (breadth-first, loops allowed); `memberUid` groups name members
  by username. A group that leaves the scope keeps its link (`present`
  false) and loses its directory members.
- **Guards.** A run that would disable more than half of the linked active
  users (and more than ten), or that finds no user while some are linked,
  stops and changes nothing unless forced: a wrong filter, a moved OU or an
  empty answer look exactly like everybody leaving. A run never disables
  the last installation administrator. A run is bounded (100 000 entries,
  five minutes).
- **Preview and history.** A dry run records what would change. Every run
  is recorded (`directory_syncs`) with counts, the first 200 conflicts and
  a stable error code. A directory that has run cannot be deleted, only
  disabled.
- **Scheduling.** Every control plane looks each minute for directories
  due; a run takes a transaction-scoped advisory lock, so a directory runs
  once at a time across replicas. The lock covers the apply, not the
  reading of the directory: a run that another one overtook while it read
  (the count of applied runs changed) is refused as busy rather than apply
  an older snapshot. The last-administrator check takes the same
  installation-wide lock as the IAM changes, in the applying transaction.
- Permissions: `directories:read` (admin, auditor) and `directories:write`
  (admin), or the installation permissions on organizations.
- **Expired Active Directory accounts** (amended 2026-12-30). An account
  whose `accountExpires` is past is disabled like one marked disabled, and
  enabled again by a run once its date is extended. A locked account stays
  enabled: the lock ends by itself.
- **Between two runs** (amended 2026-12-30), each control plane asks every
  active directory, each minute, about the linked users who hold something
  that works without their password: a session, an API or database token, an
  open connection. One who left the scope, or is disabled or expired there,
  is disabled at once, with the same guards as a run. The directory is not
  contacted when nobody is connected; a directory that fails, or whose scope
  no longer answers anyone, changes nobody. A run may be hours away, or not
  scheduled.
- **Disabling ends API tokens too** (amended 2026-12-30), as when an
  administrator disables the user (ADR-0141): enabling the user again does
  not bring them back. Registered SSH keys stay and are refused meanwhile
  (ADR-0161).

## Consequences

- Synced users log in by binding to their directory
  ([ADR-0030](0030-directory-login.md)); OIDC comes next, in its own
  change.
- The stale-data policy of the specification (refuse directory-sourced
  access when the last success is too old) is not implemented: the last
  success and the last error are recorded and shown, and a failed run
  changes nothing.
- Incremental sync (`uSNChanged`, `modifyTimestamp`) is not used: every run
  reads the whole scope, which is simple and correct for tens of thousands
  of entries.
