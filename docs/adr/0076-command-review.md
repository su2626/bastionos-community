# ADR-0076: Command review: an SSH command waits for a reviewer

- Status: Accepted (2026-11-21)
- Date: 2026-11-21
- Builds on: [ADR-0034](0034-command-policies.md) (command policies),
  [ADR-0025](0025-command-records.md) (command records),
  [ADR-0069](0069-supervision-scopes.md) (supervision scopes)

## Context

The roadmap's P4 Access Workflow lists "command confirm": some commands
should run only once someone else agrees, at the moment they are typed
(a restart in production, a `DROP` on a shared host). Command policies
(ADR-0034) can refuse, flag or let through, but not wait. Access
requests (ADR-0075) grant an account for a time, not one command.

The [engineering rules](../ENGINEERING-RULES.md) make command control a core requirement that is never
license-gated, and the SSH gateway already holds Enter until a line is
checked. Waiting for a person is that same hold, longer.

## Decision

1. **A fourth action, `review`.** A command policy whose action is
   `review` names reviewers (members and groups, at most 50 of each, at
   least one) and a longest wait, `review_minutes` (1 to 30, default 5).
   It applies to SSH only (`protocols = [ssh]`): only the SSH gateway can
   hold a command; the database gateways and ad hoc runs, which cannot,
   read `review` as `deny`. A policy of any other action names no
   reviewer. Migration 0064.
2. **The gateway holds, the control plane decides.** When a review policy
   matches an `exec` or a terminal line, the SSH gateway asks the control
   plane for a review (`POST /internal/v1/gateway/connections/{id}/command-reviews`)
   and waits (`…/{rid}/wait`, at most 20 s per call, asked again until the
   review ends, at most `review_minutes` and 30 s more). The command (or
   the Enter of its line) is passed on only once a reviewer approved it.
   The user is told it waits, then who decided; a denial shows the
   reviewer's comment.
3. **Fail closed.** Denied, expired, a policy changed (its version differs
   from the one the gateway applied), disabled or deleted since the
   connection opened, a control plane that does not answer five
   times in a row, or a gateway that cannot hold commands: the command is
   refused like a `deny`, and recorded as refused.
4. **Who decides.** One approval by one reviewer the policy named when the
   command was held (the review keeps that list), an active member of the
   organization, **never the user who typed the command**, nor an invitee
   of a shared terminal who typed in its line (the review names them,
   `typed_by`). A denial needs
   a comment, shown to the user. A decision is final.
5. **Records.** Each review is a row (`command_reviews`), audited when it
   is asked for and when it ends
   (`bastionos.audit.session.command_review/v1`, category `command`, the
   reviewer as actor). The command record names its review
   (`review_id`); whether it ran is read from the review, not from the
   gateway: a record whose review did not approve it is refused, and a
   review still pending when the gateway reports the command is closed as
   expired, so that a late approval cannot make a command that never ran
   read as run. Expired reviews nobody followed are closed every minute.
6. **Who sees.** Every member lists the reviews waiting on them
   (`view=to_review`) and their own commands' (`mine`); `all` needs
   `sessions:read` within the caller's supervision scope. Console:
   **Commands to review** in the workspace (rail `VAL`), refreshed every
   5 seconds; the policy editor offers the reviewers and the wait.
7. **Community.** Part of the core command control, not of the premium
   Access Workflow module.

## Consequences

- A held terminal blocks its keyboard until the review ends: Ctrl-C does
  not cancel a wait (the line was not sent). The longest wait is 30
  minutes.
- Reviews are polled, one short database read per waiting command each
  second: fine for hundreds of waiting commands, not designed for tens
  of thousands.
- No approval in advance or by several reviewers, and no notification
  beyond the console page: e-mail or chat notifications belong with
  notification channels (P4/P5).
- What a review policy cannot see still runs (ADR-0034 §7): a review is a
  second pair of eyes on what the gateway reads, not a sandbox.
