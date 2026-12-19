# ADR-0137: Sign-in rules: where and when users may sign in, and a reviewer's confirmation

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Builds on: [ADR-0019](0019-local-authentication-and-sessions.md) (local authentication),
  [ADR-0022](0022-totp-mfa.md) (second factor),
  [ADR-0043](0043-access-relay.md) (access relays),
  [ADR-0076](0076-command-review.md) (command review)

## Context

Access policies already narrow a connection to an asset by source
network and weekly schedule (ADR-0006). Nothing narrows the sign-in to
BastionOS itself: a valid password and second factor open the console,
or the SSH gateway, from anywhere at any hour. Other bastions offer a
"login ACL": per user, the networks and hours a sign-in is accepted
from, refused, or held until someone confirms it (JumpServer's login
ACL with its *review* action).

Users and sessions are global to the installation (ADR-0004): a sign-in
happens before an organization is chosen.

## Decision

1. **Community.** Authentication is a core requirement, never
   license-gated.
2. **Installation-wide rules** (`sign_in_rules`, migration 0098), managed
   by the installation's administrators: read with
   `installation:users:read`, changed with `installation:users:write`
   (Console › Identities › Sign-in rules). A rule has a name, a status, a
   **priority** (1 to 1000, lowest first), **who** (every user, or named
   users and groups of any organization), **conditions** (source networks
   in CIDR notation, a weekly schedule in an IANA time zone, the
   **clients** it applies to: the web console, SSH clients through the
   gateway; empty conditions match everything), and an **action**:
   `allow`, `deny` or `review`.
3. **First match decides.** At each sign-in the active rules are tried in
   priority order (then creation order); the first whose subjects and
   conditions match decides. No match allows, as before: an installation
   without rules behaves as it always did. A typical set is "allow the
   office and the VPN" then "deny everyone". A condition that cannot be
   evaluated (an unknown client address) never makes an allow or a review
   match and always makes a deny match. A disabled group still carries
   its denies and reviews, never its allows.
4. **Where.** Every way in: password (local or directory), single sign-on
   (OIDC, SAML), through an access relay (ADR-0043), and the SSH gateway
   (`Client.SSH`). The rules are tried once the first factor is
   accepted (the user is known) and again when the second factor
   completes. A **deny** is answered like wrong credentials, and audited
   (`login.failed`, `reason=sign_in_rule`, `rule_id`): from outside an
   allowed network a password cannot be tried and confirmed.
5. **Review.** A `review` rule names reviewers (users, 1 to 50) and a
   longest wait (`review_minutes`, 1 to 30, default 5). Once the user has
   passed every factor, the session is opened in the state `approval`:
   like a session waiting for its second factor, it reaches nothing but
   its own state, its review and logging out. A review row
   (`sign_in_reviews`) keeps the rule's name and reviewers as they were.
   One approval by one of those reviewers, an active user, **never the
   user signing in**, completes the session; a denial needs a comment,
   shown to the user; past `review_minutes` it expires. A decision is
   final. The console shows the user a waiting page; the SSH gateway
   tells the client it waits and holds the sign-in, asking the control
   plane every 10 s (`POST /internal/v1/gateway/sign-in/wait`).
   Reviewers find the sign-ins waiting on them under **Sign-ins to
   confirm** in the workspace (rail `COX`), refreshed every 5 seconds.
6. **Audit.** Every change of a rule is an `admin.change` of the system
   organization (`resource=sign_in_rule`). A review is audited when asked
   and when it ends (`bastionos.audit.auth.sign_in_review/v1`, category `auth`).
7. **No lock-out by mistake.** A change of the rules that would refuse
   the administrator's own sign-in, from the address and with the client
   they use now, is refused (`409 LOCKOUT`). Should the rules still lock
   everyone out, `BASTION_SIGN_IN_RULES=off` on the control plane ignores
   them (logged as a warning at start); nothing else turns them off.
8. **Test.** `POST /installation/sign-in-rules/check` says what the rules
   decide for a user, address, client and time, without signing anyone in.

## Consequences

- Rules apply to new sign-ins: open sessions are not cut when a rule
  changes. Access policies still decide each connection to an asset.
- A held SSH sign-in keeps the client waiting, at most 30 minutes; an
  SSH client with a shorter timeout gives up first.
- Reviews are polled, like command reviews: fine for tens of waiting
  sign-ins, not designed for thousands.
- No notification beyond the console page: e-mail and chat
  notifications belong with notification channels.
- A confirmation at each connection to an asset, rather than at the
  sign-in, is a separate decision.
