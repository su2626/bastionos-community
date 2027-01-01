# Target inventory (EP-INV-01)

Status: implemented for nodes, assets, protocols, accounts, zones
(§8) and site gateways (§9). Labels and import/export are later items (see §6).

## 1. Scope

The inventory says **what** users can reach: the targets (assets) of an
organization, how they are reached (protocols and ports), and the identities
used on them (accounts). It does not say **who** may reach them (access
policies, EP-AUTHZ-02) and it never holds a secret (EP-SEC-02).

Everything belongs to one organization (ADR-0004): tenant tables with
row-level security, and composite `(org_id, id)` foreign keys between them,
so a node, asset or account can never refer to another organization's rows,
even if RLS were bypassed.

## 2. Model

| Object | What it is | Lifecycle |
|---|---|---|
| **Node** | A folder of the asset tree. `parent_id` absent at the top. Sibling names are unique regardless of case and cannot contain `/` (the UI path separator). Access policies can target a node and everything below it ([ACCESS-POLICIES](ACCESS-POLICIES.md)). | Renamed, moved (never below itself: refused under a per-organization lock), deleted only when empty and named by no access policy (`409 NODE_NOT_EMPTY`). |
| **Asset** | A host, network device or database: `name` (unique per organization regardless of case), `address`, `platform`, optional `node_id`, `description`, `protocols`. | Disabled, then deleted, once approved, with its accounts and their secrets, its history kept or erased ([below](#deleting-an-asset)). A disabled asset still counts in the license; a deleted one does not. |
| **Protocol** | One protocol of an asset with its port, e.g. `ssh:22`, `rdp:3389`. The platform decides which protocols are accepted. | Replaced as a whole list on update. |
| **Platform** | A kind of target (`linux`, `windows`, `network`, `postgresql`…): category, accepted protocols, default ports. Defined in code (`inventory.Platforms`), listed by `GET /platforms`; the database only checks the identifier format, like role names (ADR-0020). | Added by releases; custom platforms are a later item. |
| **Account** | An identity used on one asset (`root`, `Administrator`, a database role): `username` (unique per asset, compared exactly because targets such as Unix and databases are case-sensitive, immutable), `credential_type` (`password` or `ssh_key`), `privileged`, `description`, `has_secret`. | Disabled, or deleted with its secret while no connection and no access policy refers to it (`409 ACCOUNT_IN_USE`). |

### Deleting an asset

A deletion is asked for, then approved
([ADR-0165](../adr/0165-asset-deletions-are-approved.md)):

- **Asking**: `POST …/assets/{assetId}/deletion-requests` with a `reason`
  and `history`, for whoever sees the asset, with `assets:read` or through
  an access of their own. One request at a time (`409
  DELETION_ALREADY_REQUESTED`); the asset carries it as `pending_deletion`
  (who and when; no name for an external member). The requester may
  withdraw it.
- **Approving or refusing**: `POST
  …/asset-deletion-requests/{requestId}/approve` or `/deny` (a refusal
  carries a comment), in the browser only, with `assets:delete`, and
  `history:erase` when the history is to be erased (`403
  HISTORY_ERASE_REQUIRED`). Never one's own request, unless nobody else in
  the organization could approve it; the audit then says so.
- **Disabled first**: the approval is refused while the asset is active
  (`409 ASSET_NOT_DISABLED`). Changing the status needs `assets:disable`.

The approval ([ADR-0164](../adr/0164-deleting-an-asset-and-its-history.md))
takes the asset, its accounts and their secrets, and frees its place in the
license and its name. `GET …/deletion` says beforehand what would go.

- `history=keep` (default): sessions, recordings, commands and file
  transfers stay, under the asset's name.
- `history=erase`: they are erased within minutes, in
  the background (task *History erasure*), and cannot be brought back.
- The rules that name it stop naming it; a rule that names nothing else is
  deleted.
- Refused while a session to it, or through it, is open
  (`409 ASSET_HAS_OPEN_SESSIONS`), or while a zone goes through it
  (`409 ASSET_IS_JUMP_HOST`), or while a password of one of its accounts is
  being rotated (`409 ROTATION_IN_PROGRESS`). A refusal changes nothing: no
  secret is destroyed, and the request stays pending.
- On a bucket with versioning, an erasure deletes every version of each
  recording. The keys of BastionOS need
  [more rights](../deployment/RECORDING-STORAGE.md#rights) for that; without
  them the history stays, and the task says which right is missing.

What an erasure does not reach: the audit log (openings and ends of
sessions, refused or reviewed commands, ad hoc commands, the deletion
itself), backups made before, events already sent to a SIEM, videos already
exported, and recordings under a retention lock (Object Lock, legal hold)
until the lock ends: those stay with their session and the erasure is tried
again every hour.

### Tags

An asset carries up to 20 free **tags** such as `prod`, `linux` or
`team=payments` (migration 0023): 1 to 64 characters of lower-case letters,
digits and `. _ - : / =`, starting with a letter or a digit. Upper case is
lowered and spaces trimmed on input; they are stored sorted, without
duplicates, and replaced as a whole on update. They find assets across the
node tree; access policies do not use them yet.

### Addresses

`address` is an IP address (IPv4 or IPv6, no zone) or a DNS host name
(RFC 1123 labels, at most 253 characters), stored in canonical lower-case
form without trailing dot. Schemes, ports, paths and names made of digits
only are refused. Gateways connect to the stored address of the asset the
control plane resolved, never to a host name supplied at connection time
([ADR-0005](../adr/0005-gateway-authorization.md)).

### Secrets

`accounts.secret_ref` names where the account's secret lives in OpenBao.
The inventory API cannot set or read it; it only reports `has_secret` and
`secret_updated_at`. Secrets are stored and removed through the write-only
secret endpoints ([ACCOUNT-SECRETS](ACCOUNT-SECRETS.md), EP-SEC-02).

### Reusable accounts

An **account template** (a "reusable account") describes an account once,
such as `nimda` or `app`, and is then given to many assets
([ADR-0028](../adr/0028-reusable-accounts.md)). It has a `name` (unique per
organization regardless of case), `username`, `credential_type`,
`privileged`, `description` and `status`, and optionally one secret stored
at `orgs/<org>/templates/<id>`.

Applying a template to assets, or to folders (each node with everything
below it, active assets only, at most 1000), gives each asset an account:
`created` when it had none of that name, `linked` when an account of that
name existed without a template, `already` when it was already linked,
`conflict` when the existing account has another credential type or
another template. A created account, or a linked one without a secret of
its own, **follows** the template (`secret_from_template`): its
`secret_ref` points at the template's secret, so one new password reaches
every follower at once, and earlier versions are destroyed. A database
check only lets `secret_ref` name the account's own path, or its
template's path while it follows it. Giving a follower a secret of its own
stops it following; removing a follower's secret never touches the
template's. A follower's credential type cannot change, nor can the
template's while it has a secret or followers (`409 TEMPLATE_IN_USE`).

A template in use is only disabled (`409 TEMPLATE_IN_USE` on delete), and
a disabled one is not applied (`409 TEMPLATE_DISABLED`).

**A secret per asset** ([ADR-0154](../adr/0154-per-asset-template-secrets.md),
Secrets Autopilot): a template with `secret_strategy: per_asset`
(`password` or `ssh_key`) holds no secret. Applying it queues, for each of
its accounts still without a secret, a push through the asset's
privileged account (`push_via`, else its service account, else `root`, else
the first by name) that
creates the account on the machine if missing and sets a generated
secret. The answer gives, per asset, `push.status`: `queued` with the
rotation, or why not (`no_privileged_account`, `not_entitled`,
`access_denied`, `rotation_in_progress`, `not_rotatable`, `unavailable`);
applying again retries. `password_rules` (`length` 16 to 64, `symbols`,
`exclude`) apply to every password generated for the template's accounts:
pushes and later rotations. In the console, the new asset form can give
templates to the asset it creates, after its first account (which can be
marked privileged).

Acceptance: a per-asset template applied to a folder creates the account
on each machine that has a privileged account, with a password of its own
that follows the template's rules; the assets without one are listed and
get theirs when the template is applied again after a privileged account
is added.

## 3. Permissions

| Permission | `org_admin` | `org_auditor` |
|---|---|---|
| `assets:read` (nodes, assets) | yes | yes |
| `assets:write` | yes | no |
| `assets:disable` (disable an asset and enable it again, ADR-0165) | yes | no |
| `assets:delete` (approve the deletion of an asset, with its accounts and their secrets, ADR-0165) | yes | no |
| `history:erase` (erase the history of an asset with it, ADR-0164) | yes | no |
| `accounts:read` | yes | yes |
| `accounts:write` | yes | no |
| `secrets:write` (store or remove an account secret, never read) | yes | no |
| `secrets:export` (export the accounts with their secrets, encrypted, ADR-0132) | yes | no |

Deleting an account needs `accounts:write` and `secrets:write`.
`org_operator` holds `assets:disable`, `org_supervisor` holds
`assets:delete`; neither holds `history:erase`. Asking for a deletion needs
no permission beyond seeing the asset.

Installation administrators act on any organization through
`installation:organizations:read` / `write`. As everywhere, an organization
the caller cannot see, or that does not exist, answers `404`; `403` only
when it is visible but the action is not allowed.

## 4. API

`GET /platforms`; `/orgs/{orgId}/nodes` (list, each node with the number of
`assets` directly in it; create) and
`/orgs/{orgId}/nodes/{nodeId}` (get, patch, delete);
`/orgs/{orgId}/assets` (list with `node_id`, `status`, `platform` and `q`
filters, create; `node_id` covers the node and its sub-nodes, the nil UUID
keeps the assets in no node, and each
repeated `tag` keeps the assets that carry it) and `/orgs/{orgId}/assets/{assetId}` (get, patch);
`/orgs/{orgId}/assets/{assetId}/deletion` (what a deletion would take) and
`/deletion-requests` (post); `/orgs/{orgId}/asset-deletion-requests` (list
with `view` and `status`) and its `/{requestId}/approve`, `/deny`, `/cancel`;
`/orgs/{orgId}/assets/{assetId}/accounts` (list, create) and
`/orgs/{orgId}/accounts/{accountId}` (get, patch, delete);
`GET /orgs/{orgId}/asset-tags` (each tag in use with its number of assets,
optional `prefix`, at most 500);
`GET /orgs/{orgId}/accounts` lists every account of the organization with
its asset name, filtered by `node_id` (with sub-nodes), `template_id` and
`q`; `/orgs/{orgId}/account-templates` (list, create),
`/orgs/{orgId}/account-templates/{templateId}` (get, patch, delete), its
`/secret` (put, delete; write-only) and `/apply` (post, with `assets` and
`nodes`). Creations accept
`Idempotency-Key`; for accounts the asset is part of the request, so the
same key and body on another asset is refused, never replayed. In a patch,
the nil UUID as `parent_id` or `node_id` means "top of the tree" or "no
node". An asset carries `active_accounts`, the number of its active
accounts (read-only), so the console can say why an asset cannot be opened.
The contract is `api/openapi/bastionos.v1.yaml`.

An account delete locks the account, checks that no history and no
policy refers to it, removes its short-lived web terminal tickets
and its row, then destroys its secret in OpenBao before the commit: if
only the commit fails, the account still claims a secret that no longer
exists, which fails safely at checkout.

Destroying a secret cannot be rolled back, so an asset delete works in two
steps. Once no session is open and no zone goes through it, the secrets of its accounts are destroyed
one account at a time, each destruction committed as that account having
no secret (audited as `secret.delete`). If OpenBao fails midway, the asset
stays, the accounts already handled are recorded without a secret, the
others keep theirs, and the delete can be tried again. Then one
transaction checks again and deletes the asset and its accounts, touching
no vault; an account given a secret meanwhile makes it start over (at most
three times). An account with a secret is kept (`503
SECRETS_UNAVAILABLE`) when OpenBao is not configured or does not answer.

## 5. Audit

Each change records a `bastionos.audit.admin.change/v1` event in the same
transaction (ADR-0021): resource `node`, `asset`, `asset_deletion_request`, `account`, `account_template`, `zone` or `connector`, action
`create`, `update` or `delete`, and the names of the changed fields; never
a secret.

## 6. Later items

- Tag selectors in access policies.
- Custom platforms and per-platform connection settings.
- CSV import and export (EP-INV-02).
- Scheduled secret rotation (Premium). Manual rotation is implemented
  ([PASSWORD-ROTATION](PASSWORD-ROTATION.md)). Delivery to gateways is
  implemented ([ACCOUNT-SECRETS](ACCOUNT-SECRETS.md) §5).
- Databases as assets get their gateway in the database gateway items.

## 7. Tests

- `internal/inventory`: address normalization, platform protocols, the tree
  (unique siblings, no cycle, delete only when empty), cross-organization
  references refused, accounts; deletes (`TestDeleteAssetsAndAccounts`:
  refused with a connection or a policy, secrets destroyed, nothing lost
  when the vault is down, the state recorded when it fails after a first
  secret).
- `internal/service` `TestInventoryEndpoints`: permissions per role,
  idempotency, `404` across organizations, deletes, audit events.
- `internal/service` `assetdeletionrequests_test.go`: who may ask and who
  may approve, one request at a time, disabled first, one's own request,
  withdrawal, erasure.
- `internal/store` `TestEveryTenantTableIsProtected` covers the new tables.

## 8. Zones (EP-SSH-09)

A zone groups assets that the gateways reach through one jump host
([ADR-0040](../adr/0040-zones-and-jump-hosts.md)).

- **Fields**: a name (unique per organization, case ignored), a
  description, and a jump account. `assets.zone_id` puts an asset in a
  zone; no zone means reached directly.
- **The jump account** is an ordinary account of an asset reached with
  SSH, and that asset is in no zone itself: one hop only. An asset that is
  a zone's jump host cannot be put in a zone (`400 JUMP_INVALID`). Users
  need no right on the jump host.
- **What cannot be deleted while it is used**:
  - A zone with assets (`409 ZONE_NOT_EMPTY`).
  - An account that a zone or a past connection uses as its jump, nor
    its asset (`409`, in use).
- **API**: `GET/POST /orgs/{orgId}/zones` (searchable with `q`,
  paginated), `GET/PATCH/DELETE /orgs/{orgId}/zones/{zoneId}`, `zone_id`
  on assets and as a filter of the asset list. Zones need `assets:read`
  and `assets:write`.
- **Console**: the **Zones** page (both layouts). The jump account is
  found by searching every asset's accounts. The asset form and the asset
  page have a searchable zone field, and the asset list a zone filter.
- **Audit**: zone `create`, `update` (with the new jump account) and
  `delete`. An access decision through a zone names the jump account and
  its asset. A jump host key trusted on first use is recorded on the jump
  host's asset, marked `as_jump_host`.

## 9. Site gateways

A site gateway is a program at a customer's site that dials out to the
central SSH gateway; the gateways reach the assets of a zone through it
([ADR-0042](../adr/0042-site-connectors.md)). It was called "site
connector" until 1.6.0; the API, the program (`site-connector`) and its
`BASTION_CONNECTOR_*` variables keep the word `connector`.

- **Fields**: a name (unique per organization, case ignored), a
  description, a status (`active`, `disabled`). Read only: the
  fingerprint of its trusted host key, and when, from which address and
  on which gateway it was last seen. It shows as connected while a
  gateway has reported it in the last 90 s.
- **Token**: made at creation and on request (`POST .../token`), shown
  once in the answer; only its SHA-256 is stored. A new token replaces
  the previous one and drops the links opened with it. Creation takes no
  `Idempotency-Key`, since its answer holds the token.
- **Host key**: the connector's own, trusted at its first link and
  required afterwards. `forget_host_key` on an update clears it, for a
  reinstalled connector.
- **Zones**: a zone has a jump account or a connector, one or the other
  (`400` otherwise). A connector that a zone or a past connection uses
  cannot be deleted (`409 CONNECTOR_IN_USE`): disable it.
- **API**: `GET/POST /orgs/{orgId}/connectors` (searchable with `q`,
  paginated), `GET/PATCH/DELETE /orgs/{orgId}/connectors/{connectorId}`,
  `POST /orgs/{orgId}/connectors/{connectorId}/token`; `connector_id` on
  zones. Connectors need `assets:read` and `assets:write`.
- **Console**: the **Site gateways** page (both layouts), with the
  token shown once and its copy button. The zone form chooses between a
  jump host and a connector, found with a search field.
- **Audit**: connector `create`, `update`, `delete`, `token.replace`,
  `host_key.trusted` and `host_key.refused` (a link refused for a
  different key). An access decision through a connector names it.
