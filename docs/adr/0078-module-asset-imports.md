# ADR-0078: Assets a premium module imports, linked to their source

- Status: Accepted (2026-11-21)
- Date: 2026-11-21
- Builds on: [ADR-0075](0075-premium-modules-and-module-grants.md) (premium
  modules and the module API), [ADR-0077](0077-module-rotations.md) (a
  module acting as a member), [ADR-0012](0012-premium-boundary.md)

## Context

P4's Infrastructure Discovery (premium) reads the inventories customers
already keep (NetBox, Proxmox VE, VMware vCenter, then the clouds) and
proposes their machines as BastionOS assets. With 400 hosts per source,
typing them in is not an option, and importing them twice is worse: a
second import must update the asset it made, never create another one or
undo what administrators changed since (the node, the protocols, the
accounts, a disabled status). The module has its own database (ADR-0075)
and never writes the core's; it needs a way to create assets, to find them
again by the item they came from, and nothing more.

## Decision

1. **A link per imported asset.** Table `module_assets` (migration 0066):
   organization, module, `external_key` (the module's key of the item in
   its source, at most 300 characters, no control characters) and the
   asset. One asset per key and one key per asset. Deleting the asset
   deletes the link: a later import creates the asset again.
2. **The module imports as a member.** Infrastructure Discovery calls
   `POST /module/v1/orgs/{org}/assets {user_id, external_key, name,
   address, platform, node_id, zone_id, description, protocols, tags}`
   (route open to that module only). The user is the administrator who
   imported, or the owner of the source for an automatic import. The core
   refuses unless the license entitles the module now
   (`MODULE_NOT_ENTITLED`) and the user is an active member holding
   `assets:write` (`USER_NOT_ALLOWED`), checked at every call as for
   rotations (ADR-0077).
3. **Create or refresh.** Without a link, the asset is created like any
   other (same checks, active, in the node and zone given, `NAME_TAKEN`
   on a name in use, `NOT_FOUND` for a node or zone that is not there)
   and linked: `201`. With a link, only the name, the address and the
   description follow the source, when they changed: `200`. The node,
   platform, protocols, tags, zone, status and accounts stay as
   administrators left them. Imports of one item are serialized.
4. **What the module reads back.** `POST
   /module/v1/orgs/{org}/assets/lookup {external_keys}` (at most 100)
   returns, for the keys that still have an asset, its ID, name and
   status, so the module shows which items are imported and which assets
   were deleted or disabled. It stays open after the license expires, as
   reading does elsewhere.
5. **Audit.** The asset's `create` or `update` admin change has the member
   as actor and names the module and the external key. The module's own
   events (sources changed, syncs run) go through `POST .../audit` under
   `bastionos.audit.infrastructure_discovery.*`, searched with the `admin`
   category.
6. **No source secrets in the core.** The tokens and passwords the module
   uses to read NetBox, Proxmox or vCenter are the module's, sealed in its
   own database with its own key (premium ADR-0004); the core never sees
   them and the module never receives an account secret.
7. **Frozen installation.** While the installation is frozen (ADR-0046),
   the module API refuses imports, as it refuses grants and rotations,
   with `423 FROZEN`, and fails closed when the freeze cannot be read.
   Lookups, reads and revoking a grant stay open.

## Consequences

- Imported assets are ordinary assets: policies, accounts, rotations and
  deletion work on them unchanged, and Community never depends on the
  module.
- A license that expires stops imports, not the assets already imported.
- The module can create assets but never read or change accounts or
  secrets through this route, nor touch assets it did not import.
- Items that disappear from a source are only reported by the module;
  disabling the asset stays an administrator's decision.
