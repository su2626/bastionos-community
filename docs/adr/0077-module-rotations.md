# ADR-0077: Rotations a premium module asks for, claimed by an SSH gateway

- Status: Accepted (2026-11-21)
- Date: 2026-11-21
- Builds on: [ADR-0070](0070-manual-password-rotation.md) (manual password
  rotation), [ADR-0075](0075-premium-modules-and-module-grants.md) (premium
  modules and the module API), [ADR-0012](0012-premium-boundary.md)

## Context

P4's Secrets Autopilot (premium) rotates passwords on a schedule. Manual
rotation (ADR-0070) runs only while a browser holds the gateway's
WebSocket: the console asks for a ticket of mode `rotate`, the gateway
redeems it for a grant decided for the administrator and their console
session, then changes the password. A schedule has no browser and no
session, yet must change nothing a person could not, and must keep every
guarantee of ADR-0070: the new password is in OpenBao before the target
sees it, outcomes are succeeded, failed or uncertain, and a module never
reads a secret.

## Decision

1. **A module asks the core, as a member.** Secrets Autopilot calls
   `POST /module/v1/orgs/{org}/rotations {account_id, user_id, length,
   reference}` on the internal listener (route open to that module only).
   The user is the one the schedule runs as, its owner. The core refuses
   unless the license entitles the module now (`MODULE_NOT_ENTITLED`),
   the user is an active member holding `secrets:write`
   (`USER_NOT_ALLOWED`), and the access decision allows that user to
   `connect` to the account now (`ACCESS_DENIED` with its reason), decided
   from no source address: a policy that names addresses does not match.
   Rotation without access to the account (a privileged account changing
   another's password) stays out of scope.
2. **The rotation is written as for a manual one**: a new password (24
   characters by default, 16 to 64) as a pending version, a row of
   `account_rotations` that names the module and its `reference` (the
   module's run), one rotation at a time per account
   (`ROTATION_IN_PROGRESS`), `NOT_ROTATABLE` for other credential types.
   No ticket: it waits, `pending`, for a gateway.
3. **An SSH gateway claims it.** Each gateway runs
   `BASTION_SSH_ROTATION_WORKERS` claimers (2 by default, 0 for none) that
   call `POST /internal/v1/gateway/rotations/claim {wait_seconds}` (long
   poll, at most 20 s; the gateway asks for 10 s, below its 15 s client
   timeout). The control plane takes the oldest waiting rotation across
   organizations, marks it `running` once, checks that the user still holds
   `secrets:write`, and decides the connection again for the user, as
   `Authorize` does for any terminal (no console session, no relay, no
   source address). The answer is the same
   grant of mode `rotate` as a redeemed ticket: the current password and
   the pending one, both wrapped for this gateway. A rotation that cannot
   run fails at once and the next one is tried: `user_inactive`,
   `user_not_allowed`, `access_denied`, `connection_refused`, `credential_unavailable`.
4. **The gateway changes the password as for a manual rotation**
   (passwd in a terminal without echo, then a sign-in with the new
   password against the host keys just seen) and reports on the
   connection; nothing is shown to anyone and nothing is recorded.
5. **Nobody claims it**: the sweep fails a module's rotation still
   `pending` after 10 minutes (`no_gateway`); running ones end as for
   manual rotations (uncertain or failed after 15 minutes).
6. **The module reads the outcome** with
   `GET /module/v1/orgs/{org}/rotations/{id}` (status, reason, times, never
   a password); another module's rotations and administrators' rotations
   are not found.
7. **Audit**: `secret.rotation.start` names the module and the reference,
   with the module as actor; the access decision is audited without a
   session; `secret.rotate` as for any rotation. Uncertain rotations are
   resolved by an administrator in the console as before.
8. **The cross-organization queue.** Row-level security shows a system
   transaction no tenant row. A second policy on `account_rotations`
   (migration 0065), enabled only by a setting that the function
   `bastionos_queued_rotations` sets for its own query, shows the
   waiting module rotations' organization, ID and age, nothing else.

## Consequences

- A schedule cannot do more than its owner: an owner who loses
  `secrets:write`, the access policy or their membership makes the next
  rotations fail, audited, until the schedule is given another owner.
- Gateways need no inbound connection and no new listener; replicas share
  the queue, and a rotation runs once.
- The module API grows by two routes and the catalog filters by
  credential type and protocol; Secrets Autopilot also reads members,
  accounts and the catalog, and writes audit events, like Access Workflow.
- Push of a new secret to other systems is not covered.
