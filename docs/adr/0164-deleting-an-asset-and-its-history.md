# ADR-0164: Deleting an asset that served, with or without its history

- Status: Accepted (asked for by the product owner, 2026-12-30)
- Date: 2026-12-30
- Amended by: [ADR-0165](0165-asset-deletions-are-approved.md) (the
  deletion is asked for, then approved; who holds `assets:delete`)
- Amends: the rule that an asset with a history can only be disabled
  ([INVENTORY](../features/INVENTORY.md)); [ADR-0045](0045-custom-roles.md)
  (two more permissions)
- Related: [ADR-0082](0082-recording-retention.md) (recordings purged by
  age), [ADR-0141](0141-api-tokens.md) (what no token holds)

## Context

An asset that a connection or a policy referred to could only be disabled.
A disabled asset still takes a place in the license, so a machine retired
years ago takes one for ever. Operators want to delete it, and to choose
whether its sessions, recordings and commands stay.

## Decision

- **An asset can be deleted whatever it was used for.** The asset, its
  accounts and their secrets go; its place in the license and its name are
  free at once.
- **Its history is kept by default.** The name, address and platform of the
  asset, and the names of its accounts, move to `deleted_assets` and
  `deleted_accounts` (migrations 0114 and 0115). What reads the history joins the
  views `history_assets` and `history_accounts`, which hold both the live
  and the deleted ones. Everything else keeps reading `assets`.
- **Or erased, when asked** (`DELETE …/assets/{id}?history=erase`): the
  connections, their recordings (objects included), searchable text,
  commands, file transfers, reviews, shares and live views, and the lines
  of the asset in ad hoc runs. The control plane does it in the background
  (task `asset_history_erasure`), objects first. The application role still
  deletes none of these rows: a `SECURITY DEFINER` function does, only for
  a deleted asset whose erasure was asked, never for one that still exists.
- **Two permissions.** `assets:delete`: `org_admin`, `org_operator`, and
  the custom roles and API tokens that could delete an asset before.
  `history:erase`: `org_admin` only, grantable in a custom role, given by
  no installation role and held by no API token, like `secrets:export`.
- **The rules stop naming the asset.** A rule that names nothing else is
  deleted: a command, masking or clipboard policy without a target applies
  to every asset, so emptying it would widen it. Each change is audited.
- **Refused** while a session to the asset, or through it, is open
  (`409 ASSET_HAS_OPEN_SESSIONS`), and while a zone goes through it
  (`409 ASSET_IS_JUMP_HOST`). A refusal destroys no secret: the secrets go
  last, in the transaction that locks the asset and has already deleted the
  rest. No session can be authorized in between. If the secret store fails
  midway, the asset stays, and the accounts whose secret is gone say so.
- **Erased means every version.** On a bucket with versioning, a plain
  deletion only hides an object. The erasure deletes all its versions and
  delete markers, those of recordings a retention purged before included.
  If the bucket keeps versions and does not let them be listed, the erasure
  fails and says so rather than claim to be done. The purge by age
  (ADR-0082) is unchanged: there, the bucket's lifecycle rules decide.
- **A retention lock wins.** A recording the bucket refuses to delete stays
  with its session, all its versions included, and a governance retention is
  never bypassed; the erasure is tried again every hour, and the task
  shows the error.

## Consequences

- The audit chain is never touched. It keeps the opening and the end of
  each session, the commands that were refused, reviewed or alerted on, ad
  hoc commands, and who deleted the asset, when, and what was erased
  (`bastionos.audit.admin.asset_history.erased/v1`).
- Backups made before, events already sent to a SIEM and videos already
  exported are out of reach of the erasure.
- An erasure cannot be undone, nor stopped once asked.
- A gateway may upload a recording after its session was erased. The IDs of
  erased connections are kept (`erased_connections`) so that this recording
  is deleted too; a session unknown for another reason, such as a restored
  database, keeps its recording.
- The history tables have no foreign key to `assets` and `accounts` any
  more. Triggers keep the promise: a row is added for a live account only,
  and an account the history refers to goes only once it is in
  `deleted_accounts`.
- An account alone still cannot be deleted once it served; it goes with its
  asset.

## Alternatives

- **A `deleted` status on `assets`**: every query, the license count and
  the premium modules would have to leave it out; one forgotten and a
  deleted asset comes back.
- **Not counting disabled assets in the license**: the cap could be passed
  by disabling and enabling in turn.
- **Erasing in the request**: thousands of recordings do not fit in one.
