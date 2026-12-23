# Clipboard policies

Who may copy text from a remote desktop, or paste text into one, and how
much, per user, asset and account ([ADR-0160](../adr/0160-rules-by-attribute-priority-and-clipboard.md)).
Community.

## 1. Model

| Field | Meaning |
|---|---|
| `name`, `description` | Name unique per organization regardless of case. |
| `status` | `active` or `disabled`. |
| `priority` | 1 to 1000. Lowest first, then name. |
| `operations` | `copy` (from the desktop to the user), `paste` (from the user to the desktop), or both. |
| `action` | `allow` or `deny`. |
| `copy_max_chars`, `paste_max_chars` | For an allow: characters of text, 0 for the installation's limit (256 KiB). |
| `download_max_bytes`, `upload_max_bytes` | For an allow: bytes per file on the shared drive of native RDP, 0 for the installation's limit (256 MB). |
| `subjects`, `user_filter` | Users and groups, or users chosen by attributes; **none: every member**. |
| `targets`, `asset_filter`, `account_names` | Nodes, assets and accounts, or targets chosen by attributes, and accounts by username; **none: every account**. |
| `version` | Goes up with each change; an update names the version it replaces. |

Filters and account names work as for access policies
([ACCESS-POLICIES.md](ACCESS-POLICIES.md)).

## 2. Decision

For each operation, the first active policy that applies to the user and
the account and names the operation decides: allowed within its limits, or
refused. When no policy names it, nothing changes from before: copy needs
the `download` action of the access, paste needs `upload`.

The control plane decides when the connection is granted; the SSH gateway
enforces it:

- native RDP: the clipboard channel (`cliprdr`) and the shared drive. A
  refused copy or paste closes the drive that way too; an allowed one
  never gives files without the access's `download` or `upload`;
- desktops in the browser (guacd): clipboard streams. A stream under a
  limit is held until its end, then passed whole; a text over its limit
  is dropped whole, never cut.

A policy changed during a session applies to the next connection.

## 3. Administration

`GET/POST /orgs/{orgId}/clipboard-policies`,
`GET/PUT/DELETE /orgs/{orgId}/clipboard-policies/{policyId}`, with
`policies:read` and `policies:write`. Console: **Console → Access control →
Clipboard** (code `PPR`). Each change is audited (`admin.change`,
`resource=clipboard_policy`).

During a rolling upgrade, a gateway on 1.6.2 ignores these policies: write
them once every node runs 1.6.3.

## 4. Tests

- `internal/clippolicy`: normalization, decision order, stored policies.
- SSH gateway (`internal/proxy`): held paste released whole, copy over its
  limit dropped, no limit passes as before.
- Web: the list and the editor.
