# ADR-0037: Session sharing by invitation, control bounded by the invitee's own access

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0036](0036-live-monitoring.md) (live view through the
  gateway that holds the connection), [ADR-0026](0026-web-terminal.md)
  (web terminal tickets), [ADR-0006](0006-authorization-model.md)
  (authorization model)

## Context

The roadmap's P2 asks for SSH session sharing (EP-SSH-07, threat T18:
an observer takes control, an invitation leaks). The specification
([SSH-AUDIT-AND-SESSION-CONTROL](../features/SSH-AUDIT-AND-SESSION-CONTROL.md))
asks for an invitation per session with expiry and revocation, observer by
default, control only by explicit grant, every participant identified,
joins, departures and control handovers recorded, and commands attributed
where possible. Live monitoring (ADR-0036) already shows a connection, as
it is recorded, through the gateway that holds it.

## Decision

- **Only the user of the connection invites**, and only on an active SSH
  connection (native client or web terminal). The invitee is named by
  their exact username: the console does not list the members of the
  organization to users. They must be an active member, other than the
  user. `POST /orgs/{id}/connections/{connectionId}/shares {username,
  mode, expires_in_minutes}`: mode `observe` (default) or `control`, 1 to
  480 minutes (default 60), never beyond the connection's own expiry. One
  invitation in force per invitee and connection (`409 SHARE_EXISTS`); an
  expired one is closed so a new one can be made. Stored in
  `connection_shares` (migration 0033).
- **The invitation is bound to an identity, never a link.** The invitee
  asks for a single-use ticket (`POST /shares/{id}/tickets`, 30 s,
  `no-store`) from their own console session, with its second factor. A
  leaked ticket or invitation identifier is useless to anyone else.
- **The gateway that holds the connection serves the view**, as for
  monitoring: `{"type":"join","ticket":…}` on `/terminal/ws`, the ticket
  redeemed once at `/internal/v1/gateway/shares` by that gateway only.
  The invitee sees the copy of the recording (backlog, then live output),
  never the user's keys.
- **Control is the intersection of two grants.** The invitee types only
  while the invitation's mode is `control` **and** their own access
  decision allows `connect` on the connection's account
  ([ACCESS-POLICIES](../features/ACCESS-POLICIES.md), with the address
  they joined from). Sharing never widens anyone's access: an invitee
  without access of their own observes, and the console tells them why
  (`control_refused`). The user grants and takes back control at any time
  (`PATCH /shares/{id} {mode}`); both are checked again at each heartbeat
  (about 5 s), as are the invitation, the invitee's session and
  membership.
- **The invitee's keys go through the same path as the user's.** The
  gateway passes them to the channel's input with the same command
  policies (a refused line never runs) and the same command records. A
  line the invitee typed in is recorded with `typed_by` (their user ID,
  stored in `commands.typed_by`, checked by the control plane against the
  invitations of that connection), in the command list and in the audit
  event. Attribution is per line: a line both typed in lists both. An
  invitee's keys are passed line by line (each line names them), and
  only while they still have control, asked again after waiting for
  others' keys and before each line: keys queued when control is
  withdrawn never reach the target.
- **Revocation** by the user, or by an administrator who may terminate
  sessions (`sessions:terminate`, `installation:organizations:write`),
  ends the invitation and, at the next heartbeat, the view. Idempotent.
- **Audited**: `session.share.invited`, `joined`, `left` (with the
  reason), `control_granted`, `control_withdrawn`, `revoked`, with the
  connection as target, the invitee as `participant_id`.
- **The console**: a sharing pane beside the web terminal (invite, grant
  or take back control, revoke, who is connected), and a **Shared
  sessions** page for every member: invitations received (join), and the
  member's own open SSH connections, which a native SSH client's
  connection can be shared from.

## Consequences

- Sharing is not a way around access policies, MFA or command policies:
  an invitee who could not open the account themselves never types in it.
- Attribution is approximate in one case: when both the user and an
  invitee type in the same line, both are listed, without saying who
  typed what. Characters never are.
- The user is told who is invited and connected in the sharing pane; the
  terminal itself shows no banner. A native SSH client sees nothing; the
  user shares from the console and sees the participants there.
- One gateway: as for monitoring, a join reaching another gateway is
  refused (`CONNECTION_ELSEWHERE`) until the HA work relays views
  (done: [ADR-0038](0038-view-relay-between-gateways.md)).
- Several invitees may be in control at once; their keys are serialized
  line by line by the gateway.

## Edition

Community, as the parity matrix lists it.
