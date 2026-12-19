# ADR-0138: Confirmation by a reviewer at each connection to an asset

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Builds on: [ADR-0006](0006-access-policy-model.md) (access policies),
  [ADR-0076](0076-command-review.md) (command review),
  [ADR-0137](0137-sign-in-rules.md) (sign-in rules)

## Context

ADR-0137 holds a sign-in to BastionOS until a reviewer confirms it.
Other bastions also hold each *connection to an asset* (JumpServer's
"login asset confirm"): a user allowed on a production server still
needs someone to say yes, now, for this connection. Access Workflow
(premium) grants access for a period after an approval chain; that is a
request ahead of time, not a check at the moment of connecting.

## Decision

1. **Community**, as an option of an allow access policy:
   `confirmation {users, groups, minutes}` (columns `confirm_users`,
   `confirm_groups`, `confirm_minutes` of `access_policies`, migration
   0099). Up to 50 users and 50 groups; 1 to 30 minutes, 5 by default.
   Denies take no confirmation.
2. **When it applies.** The access decision collects the allows that
   grant the action asked and carry a confirmation; their reviewers are
   merged, the longest delay wins. One allow without confirmation that
   grants the same action does not lift it: the stricter rule holds.
3. **One confirmation opens one connection.** A pending confirmation
   (`connection_reviews`) is bound to the user, the console session (or
   the SSH sign-in) that asked, the account and the protocol. Once
   approved, the next ticket, launch code, database token or SSH
   connection of that session to that account uses it within 10
   minutes (`used_at`), then a new one is needed. Asking again while one
   is pending returns the same one.
4. **Who decides.** One of the users, or a member of one of the groups,
   never the user who connects; a deny needs a comment. The page
   *Connections to confirm* (rail `COX`) shows the connections to assets
   and the sign-ins to BastionOS (ADR-0137) side by side. Unanswered,
   it expires (task `connection_review_expiry`, every minute).
5. **Waiting.** The API answers `409 CONFIRMATION_REQUIRED` with the
   `review_id`; the console shows a panel that follows it and tells the
   user to connect again once confirmed. The SSH gateway asks with
   `can_confirm` and holds the client (keyboard-interactive messages,
   `POST /internal/v1/gateway/connection-confirmation/wait`). A path
   that cannot wait (ad hoc and exec tickets, other gateways, a launch
   code redeemed by the desktop client) is refused with the reason
   `confirmation_required`; a ticket, launch code or token issued after
   a confirmation carries `confirmed` and is not asked again.
6. **Audit.** `bastionos.audit.session.connection_review/v1` for each
   request and decision; scheduled rotations by modules skip the
   confirmation.

## Consequences

- A connection may wait several minutes; the panel and the SSH client
  say so and give the reviewer's name and comment.
- Open sessions are never cut: the confirmation is asked before.
