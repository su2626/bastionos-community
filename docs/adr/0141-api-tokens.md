# ADR-0141: API tokens of users

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Builds on: [ADR-0019](0019-local-authentication-and-sessions.md) (local
  authentication and sessions), [ADR-0044](0044-roles-by-function.md)
  (roles by function), [ADR-0045](0045-custom-roles.md) (custom roles)

## Context

The API (`/api/v1`) answered only to the session cookie of the console,
with its CSRF token and second factor: a script, a CMDB, Terraform, a SIEM
or a monitoring probe could only imitate a browser, with a local account
without second factor and a session that ends after its idle timeout. The
contract already named a `bearerToken` scheme for EP-IAM-07 ("API tokens,
scoped, expiring"), unimplemented. Other bastions give each user tokens,
often with the user's full rights. Administrators asked for ready-made
rights, so that a token made for one precise task (read the inventory, feed
a SIEM) carries no more than that task needs.

## Decision

1. **Every edition, every user.** Authentication is a core requirement. A
   user creates tokens for themselves, in the console only
   (`POST /me/api-tokens`); a token never makes another token.
2. **The token acts as its user, never beyond.** Each request holds the
   user's permissions of the moment (roles, custom roles, groups, as for
   the console) narrowed to the token's scope: `authz.Service.Permissions`
   intersects them with the scope carried by the request context, for the
   token's user only, so that checks made about another user are not
   narrowed. Membership (`organization:read`) always stays.
3. **Scope.** `preset` is `full` (all of the user's rights), `custom` (a
   list of known permissions) or a ready-made scope of
   `authz.TokenPresets`: `read_only` (every `…:read`), `inventory_read`,
   `inventory_manage`, `audit_read`, `identities_manage`, `access_manage`,
   `monitoring`. The resolved list is stored with the token
   (`api_tokens.permissions`), so that a later change of a preset does not
   widen existing tokens. `org_id`, when set, limits the token to one
   organization the user belongs to; installation permissions then give
   nothing, even when that organization is the system one.
   `secrets:export` (ADR-0132) is never held by a token, not even `full`,
   and cannot be chosen.
   The sign-in rules (ADR-0137) are checked at every call, as for a
   console sign-in: a rule that denies, or that would ask a reviewer,
   answers `403 SIGN_IN_RULE`. Operations open to a session held for a
   reviewer are closed to tokens.
4. **Lifetime.** An expiry is required, from one hour to 366 days (the
   console offers 7, 30, 90 and 365 days). A token ends when revoked, when
   its user is disabled (re-enabling the account does not bring it back),
   and when the user's password is set again (with
   sessions and database tokens). At most 50 active tokens per user.
5. **Storage.** `api_tokens` (migration 0101), global like `sessions`: the
   SHA-256 of 32 random bytes, never the token; the token is
   `bos_` + base64url, shown once, so that secret scanners can match it;
   the first eight characters after `bos_` (`prefix`) tell tokens apart.
   Last use (time and address) is written at most once a minute. Nothing is
   deleted: revoked tokens stay for the audit trail; lists show them for
   30 days.
6. **Use.** `Authorization: Bearer bos_…`. With the header, the request is
   authenticated by the token alone, cookie or not, and needs no CSRF
   token (browsers never send the header on their own). Unknown, expired
   and revoked tokens answer `401 UNAUTHENTICATED`. Requests through an
   access relay (ADR-0043) refuse tokens. Public operations ignore the
   header.
7. **What stays with the console.** Operations tied to a browser session
   answer `403 BROWSER_SESSION_REQUIRED`: the second-factor steps
   (`x-bastionos-mfa-step`, `x-bastionos-key-step`, among them
   `GET /auth/session`) and those marked `x-bastionos-browser-only`:
   second-factor management, terminal, monitor and ad hoc tickets, launch
   codes of the BastionOS client,
   database tokens, password rotation runs, session sharing and guest
   links, panic mode actions and installation settings, SCIM tokens, and
   API tokens themselves. A token cannot open SSH, RDP or a database: it
   automates administration, not access.
   Nor is a token a way to an account that holds more than it does, which
   would do in the console what is closed here. Setting a member's
   password is marked `x-bastionos-browser-only`. A role is given with a
   token (binding, new member of a group that holds roles, such a group
   made active again, new permissions of a custom role) only when the
   token holds every permission of that role, and never `roles:write`:
   `org_admin` and the export of secrets are out of reach
   (`authz.TokenMayGrant`). Marking a member as no longer external, which
   gives them the roles of their groups, is closed too. All answer
   `403 BROWSER_SESSION_REQUIRED`.
   Two more acts answer the same although the scope holds the
   permission. A token does not create, replace or delete an access
   policy that names its own user or one of their groups: it would give
   itself access that its user's console session then uses. A token
   stores the first secret of an account or of a reusable account, as an
   import does, and neither replaces nor removes one: it would put a
   password it knows on an account in use.
8. **Audit.** Creating and revoking are `admin.change` events
   (`api_token`, with name, prefix, scope, organization and expiry). A
   change made with a token is recorded as its user, the actor's display
   naming the token: `alice (API token bos_AbCdEf12)`.
9. **Administration.** Those with `installation:users:read` list every
   token of the installation (`GET /api-tokens`); those with
   `installation:users:write` revoke any (`DELETE /api-tokens/{id}`).
10. **Console.** Settings › API tokens, in both skins: the form (name,
    rights as ready-made scope, all rights or rights ticked one by one,
    organization, lifetime), the token shown once with a `curl` example,
    the caller's tokens with their scope, expiry and last use, and, for
    those who see the users, every token of the installation.

## Consequences

- Automation no longer needs a local account without second factor. A
  token is a bearer secret: it is as strong as where it is kept; short
  lifetimes and narrow scopes are the defaults the console steers to.
- A second factor is not asked of a token; it was given to open the
  console session that made it, and the token cannot reach what needs one.
- Operations that do not check a permission (the caller's own access,
  preferences, connections) stay open to any token of their user, as they
  only show the user's own data.
- Not done: tokens for service accounts without a person, IP allow lists
  per token, and rate limits per token beyond those of the API.
