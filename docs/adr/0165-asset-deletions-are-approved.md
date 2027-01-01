# ADR-0165: The deletion of an asset is asked for, then approved

- Status: Accepted (asked for by the product owner, 2026-12-31)
- Date: 2026-12-31
- Amends: [ADR-0164](0164-deleting-an-asset-and-its-history.md) (who
  deletes an asset, and how); [ADR-0044](0044-roles-by-function.md) (rights
  of `org_operator` and `org_supervisor`)
- Related: [ADR-0045](0045-custom-roles.md) (custom roles),
  [ADR-0141](0141-api-tokens.md) (API tokens)

## Context

With ADR-0164, one operator could delete an asset alone, in one step. The
people who know that a machine is gone are often those who use it, and they
could not say so. Two people could also work on the same deletion without
knowing.

## Decision

- **Nobody deletes an asset directly.** `DELETE …/assets/{id}` is gone. A
  deletion is asked for, then approved, and the approval deletes.
- **Whoever sees the asset may ask**, with a reason and whether the history
  is kept or erased: with `assets:read`, or through an access of their own.
  An asset they do not see answers `404`.
- **One request at a time.** A unique index on the pending requests of an
  asset holds the rule, not only the console: a second request answers
  `409 DELETION_ALREADY_REQUESTED`. The asset shows who asked and when to
  everyone who sees it; an external member is not told the name.
- **Only a disabled asset is deleted.** A request may be made while it is
  active; its approval is refused (`409 ASSET_NOT_DISABLED`) until then.
- **Disabling is a right of its own**, `assets:disable`: `org_admin`,
  `org_operator`, and the custom roles and API tokens that held
  `assets:write` before, so that nothing changes for them. It covers every
  change of status, in the CSV import too.
- **`assets:delete` now means approving a deletion**: `org_admin`,
  `org_supervisor`, and custom roles. `org_operator` no longer holds it.
  Approving an erasure also needs `history:erase`. Both decisions are made
  in the browser, never with an API token.
- **Never one's own request**, unless nobody else in the organization could
  approve it. The audit event then says `self_approved`.
- **The requester may withdraw** their request while it waits.
- **The checks of ADR-0164 are made at the approval**: open sessions, a zone
  that goes through the asset, a rotation in progress. When one refuses, the
  request stays pending.

Every edition has it. The approval circuits drawn in Access Workflow are
about access requests and do not apply here.

## Consequences

- Table `asset_deletion_requests` (migration 0116). It keeps the name of the
  asset, so a request can still be read after the deletion.
- A script that called `DELETE …/assets/{id}` must create a request instead.
- An operator who deleted assets alone needs a supervisor or an
  administrator from now on.
- The audit event of the deletion names the request and who made it.

## Alternatives

- **An approval only when the history is erased**: the asset, its accounts
  and their secrets are lost in both cases.
- **Disabling the asset when the request is made**: anyone who may open a
  machine could then take it out of service.
