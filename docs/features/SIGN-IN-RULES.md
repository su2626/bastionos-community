# Sign-in rules

Status: **implemented** for the web console, single sign-on, access
relays and the SSH gateway ([ADR-0137](../adr/0137-sign-in-rules.md)).

**Availability:** Community.

Sign-in rules decide, for the whole installation, from where, when and
with which client a user may sign in to BastionOS, and whether a reviewer
must confirm the sign-in. Access policies
([ACCESS-POLICIES](ACCESS-POLICIES.md)) still decide each connection to an
asset afterwards.

## 1. Model

| Field | Meaning |
|---|---|
| `name`, `description` | Name unique in the installation regardless of case. |
| `status` | `active` or `disabled`. |
| `priority` | 1 to 1000; tried lowest first, then by creation; **the first that matches decides**; none matches: the sign-in goes through. |
| `all_users`, `users`, `groups` | Every user, or named users and groups (of any organization). A disabled group still carries denies and reviews, never allows. |
| `clients` | `console`, `ssh`; empty for both. |
| `source_cidrs`, `source_ranges` | Source networks, and ranges `a.b.c.d-e.f.g.h` (ADR-0160); empty for any address. |
| `user_filter` | Users chosen by attributes (`username`, `display_name`, `email`, `group`), up to 10 conditions that must all hold (ADR-0160); a condition on `group` names its `organizations`, whose groups alone count. Replaces `all_users`, `users` and `groups`. |
| `time_zone`, `schedule` | Weekly windows (up to 84, drawn on a grid in the console) in an IANA zone; empty for any time. |
| `action` | `allow`, `deny`, `review` or `notify`. |
| `reviewers`, `review_minutes` | For `review`: 1 to 50 users, and the longest wait (1 to 30 minutes, default 5). For `notify`: the users told. |
| `version` | Goes up with each change; an update names the version it replaces (`409 STALE` otherwise). |

A condition that cannot be evaluated (an unknown client address) never
makes an allow or a review match, and always makes a deny match.

## 2. Sign-in

The rules are tried once the first factor is accepted and again when the
second factor completes, for passwords (local or directory), OIDC, SAML,
external access portals and the SSH gateway.

- **deny**: answered like wrong credentials; audited as `login.failed`
  with `reason=sign_in_rule` and the rule.
- **review**: the session opens in the state `approval` and reaches
  nothing but `GET /auth/session`, `GET /auth/sign-in-review` and logging
  out (`403 SIGN_IN_APPROVAL_REQUIRED` otherwise). The console shows a
  waiting page; the SSH gateway prints that it waits and holds the
  client (`POST /internal/v1/gateway/sign-in/wait`, 10 s per call). One
  reviewer approves (never the user signing in) or denies with a
  comment; past the wait the review expires
  (task `sign_in_review_expiry`, every minute).

- **notify**: the sign-in goes through; a review in status `notified`
  names the rule's reviewers, who see it under the view `notices`
  (`GET /sign-in-reviews?view=notices`). Nothing waits for them.

Reviewers decide under **Sign-ins to confirm** in the workspace
(`/sign-in-reviews`, `GET /sign-in-reviews?view=to_review|mine|all`,
`POST /sign-in-reviews/{id}/approve|deny`); the `all` view needs
`installation:users:read`.

## 3. Administration

Console › Identities › **Sign-in rules** (`/admin/sign-in-rules`):
read with `installation:users:read`, changed with
`installation:users:write`. `POST /installation/sign-in-rules/check`
tells what the rules decide for a user, an address, a client and a time.

A change that would refuse its author's own sign-in, from the address and
client in use, is refused (`409 LOCKOUT`). If the rules still lock
everyone out, start the control plane with `BASTION_SIGN_IN_RULES=off`:
the rules are ignored (a warning at start, and the page says so) until
the variable is removed.

## 4. Audit

Rule changes: `admin.change` of the system organization,
`resource=sign_in_rule`. Reviews: `bastionos.audit.auth.sign_in_review/v1`
(category `auth`) when asked and when they end.

## 5. Tests

- `internal/signin`: evaluation order, conditions, normalization, lock-out
  guard, groups through organization membership.
- `internal/auth`: allow, deny, client-specific rules, review approved,
  denied, expired, self-approval refused, `BASTION_SIGN_IN_RULES=off`.
- SSH gateway: a held sign-in approved, denied and expired.
- Web: the waiting page, the reviewers' page, the rules page and the
  lock-out message.
