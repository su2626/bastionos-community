# ADR-0131: Importing and exporting assets in CSV

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Builds on: [ADR-0098](0098-community-core-and-enterprise-build.md)
  (editions and the asset cap), [ADR-0119](0119-target-address-guard.md)
  (addresses that are never targets), [ADR-0121](0121-hypervisor-import.md)
  (one-off import of a hypervisor's machines)

## Context

An administrator who arrives with an existing inventory (a spreadsheet,
an export of another bastion, a CMDB extract) has to type every asset.
The import of Proxmox VE and VMware covers virtual machines only; physical
servers, network devices and databases still go one at a time. JumpServer
and the other PAMs offer a spreadsheet import and export of assets.

The product owner asked (2026-12-16) for the import and export of assets
in CSV, in Community.

## Decision

### 1. One format for the export and the import

`GET /orgs/{orgId}/asset-csv` exports the assets the list's filters keep
(node, status, platform, search, zone, tags), every page, in creation
order; `POST /orgs/{orgId}/asset-csv` imports the same format, so a file
exported, edited in a spreadsheet and imported changes what was edited.

Columns: `name`, `address`, `platform`, `protocols` (`ssh:22 rdp:3389`; a
protocol without port takes the platform's default), `node` (the path of
names, `Production/Web`), `zone` (its name), `tags` (separated by spaces),
`description`, `status`. UTF-8 with a byte order mark and CRLF, as
spreadsheets read it. A value that starts like a formula (`=`, `+`, `-`,
`@`, tab, carriage return) is written after an apostrophe, which the
import removes.

The file holds no account and no secret: the export of accounts with
their secrets is a separate decision.

### 2. The import is read first, then confirmed

The import reads a header naming the columns in any order (`name`,
`address`, `platform` required, unknown columns refused so that a typo is
not silently ignored), commas or semicolons (spreadsheets in French write
semicolons), at most 2,000 assets in 1 MB (the API's body limit); the
platform by its ID or its display name. With `dry_run` nothing changes and
each row says what the import would do; the console always shows that
first, then imports on confirmation.

An asset is matched by its name, unique regardless of case. A name no
asset carries creates one. An existing asset is skipped unless
`update_existing` is set; then it takes the row's values, and an empty
cell keeps what it has (a file of names and addresses does not wipe the
tags). A node path that does not exist is created; a zone must exist.
Imported assets are never deleted: an asset missing from the file stays.

### 3. Each row on its own, through the usual rules

Each row is imported in its own transaction, with the folders it creates, and audited like any change
(`asset` `create` or `update`, with `source` `csv`), plus one summary event
(`asset_import` `csv`, the counts). The rules are those of an asset
created by hand: the address guard (ADR-0119), the protocols the platform
accepts, the platforms and protocols the edition opens
(`EDITION_REQUIRED`), the jump host of a zone that cannot be put in one.
The asset cap (ADR-0098) stops the creations, the rows after answering
`NOT_TRIED`; updates go on and are never refused by it. An update is
checked against the edition only for the platform or protocols it changes. The export is audited
(`assets` `export`, with its filters) before anything is read.

Permissions: `assets:read` (or `installation:organizations:read`) to
export, `assets:write` (or `installation:organizations:write`) to import.

## Consequences

- No migration.
- The console's Assets page gains "export CSV" (what the filters keep) and
  "import CSV" (model file, read, confirm).
- An import of 2,000 rows makes up to 2,000 transactions; it runs in the
  request, a few seconds at most on the usual hardware.
- Accounts and their secrets are not part of it.
