# API tokens

Status: **implemented** (EP-IAM-07, every edition). Decision:
[ADR-0141](../adr/0141-api-tokens.md). Migration 0101 (`api_tokens`).

## 1. Scope

Each user makes tokens for their scripts and tools (CMDB import,
Terraform, SIEM, monitoring) to call `/api/v1` without a browser. A token
acts as its user and never beyond: what a call may do is the user's
permissions at the time of the call, narrowed to the token's scope. A token
does not open SSH, RDP or a database: it automates administration, not
access.

## 2. Where in the console

Settings › **API tokens** (Console skin: rail "réglages / settings";
Classic skin: menu "Paramètres / Settings"), for every user.

- **New token**: name; rights: *all my rights*, a ready-made scope, or
  *chosen rights* ticked one by one; organization (all of the user's, or
  one); lifetime 7, 30, 90 or 365 days.
- The token is shown **once**, with a `curl` example.
- **My tokens**: scope, organization, expiry, last use and address; revoke.
- **Every token of the installation**: for those with
  `installation:users:read`; revoking any needs `installation:users:write`.

## 3. Ready-made scopes

| Preset | Permissions | Typical use |
|---|---|---|
| `full` | all of the user's | personal automation |
| `read_only` | every `…:read` | reporting, inventory export |
| `inventory_read` | `assets:read`, `accounts:read` | CMDB comparison |
| `inventory_manage` | assets, accounts, `secrets:write` | CMDB or Terraform sync |
| `audit_read` | `audit:read`, `sessions:read`, `recordings:read`, `installation:audit:read`, `installation:audit-export:read` | SIEM collection |
| `identities_manage` | members, groups, `installation:users:*`, `installation:organizations:read` | provisioning scripts |
| `access_manage` | `policies:*`, `access_requests:read` and the reads they need | access rules as code |
| `monitoring` | `sessions:read`, `installation:operations:read`, `installation:alerts:read` | supervision probes |
| `custom` | the permissions chosen | anything else |

`organization:read` always comes with a token. A permission the user does
not hold gives nothing.

## 4. API

| Operation | Auth | Result |
|---|---|---|
| `GET /api/v1/api-token-presets` | session or token | the ready-made scopes and every permission |
| `GET /api/v1/me/api-tokens` | session | the caller's tokens, newest first, revoked and expired ones for 30 days |
| `POST /api/v1/me/api-tokens` `{name, preset, permissions?, org_id?, expires_at}` | session + CSRF | `201` `{token, secret}` (`Cache-Control: no-store`); `400`, `409 TOO_MANY_TOKENS` (50 active), `423 FROZEN` |
| `DELETE /api/v1/me/api-tokens/{id}` | session + CSRF | `204`; `404` for someone else's or an already revoked token |
| `GET /api/v1/api-tokens` | session, `installation:users:read` | every token, with its user |
| `DELETE /api/v1/api-tokens/{id}` | session + CSRF, `installation:users:write` | `204` |

Use:

```sh
curl -H "Authorization: Bearer bos_…" https://bastion.example.com/api/v1/orgs
curl -H "Authorization: Bearer bos_…" https://bastion.example.com/api/v1/orgs/<org>/assets
curl -X POST -H "Authorization: Bearer bos_…" -H 'Content-Type: application/json' \
  -d '{"name":"web-01","address":"10.0.0.1","platform":"linux"}' \
  https://bastion.example.com/api/v1/orgs/<org>/assets
```

No CSRF token is needed with a bearer token. Errors: `401 UNAUTHENTICATED`
(unknown, expired or revoked token, disabled user), `403 FORBIDDEN` (outside
the scope or the user's rights), `403 BROWSER_SESSION_REQUIRED` (an
operation of the console session, §5), `403 SIGN_IN_RULE` (a sign-in rule
refuses the user from this network or at this hour, ADR-0137).

## 5. Closed to tokens

Second-factor steps and management, `GET /auth/session`, terminal, monitor
and ad hoc tickets, launch codes of the BastionOS client, database tokens,
password rotation runs, session
sharing and guest links, panic mode actions and installation settings,
SCIM tokens, API tokens themselves, SSH keys of the user, setting a member's password, removing
the secret of an account or of a reusable account. They are marked
`x-bastionos-browser-only` in the contract.

Two checks answer the same code on operations otherwise open to tokens:

- **Access policies.** A token does not create, replace or delete a policy
  whose subjects name its own user or a group they belong to. Policies
  for other users and groups stay open (`access_manage`).
- **Secrets.** A token stores the first secret of an account or of a
  reusable account (`inventory_manage`: import, CMDB or Terraform sync).
  Once a secret is there, replacing it needs the console.

A token is not a way to an account that holds more than the token does.
It creates members, without a password, and gives a role (a binding, a
new member of a group that holds roles, such a group made active again,
new permissions of a custom role) only when it holds every permission of
that role itself: never `org_admin`, never the export of secrets. Marking
a member as no longer external is closed too. The same
`403 BROWSER_SESSION_REQUIRED` answers.

## 6. Security

- Only the SHA-256 of the token is stored; `bos_` + 43 base64url characters
  (256 bits); the prefix lets secret scanners find leaked tokens.
- Expiry required (1 hour to 366 days). Ends on revocation, on the user's
  deactivation and when their password is set again.
- Creating and revoking are audited (`admin.change`, `api_token`). Changes
  made with a token are recorded as its user, the actor naming the token:
  `alice (API token bos_AbCdEf12)`.
- Refused through an external access portal.

## 7. Acceptance

Covered by `internal/service/apitokens_test.go` (real database) and
`web/src/pages/ApiTokens.test.tsx`: ready-made scope reads but does not
write; `full` holds the user's rights and no more; organization limit;
custom permissions; browser-only operations refused; own access policy
and secret replacement refused; no password set and no wider role given
with a token (`apitokens_grant_test.go`, `authz/tokengrant_test.go`); bad
tokens and bad
requests; own and administrator lists and revocation; password reset and
deactivation end tokens; the audit names the token.
