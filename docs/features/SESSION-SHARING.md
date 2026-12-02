# Session sharing

**Availability:** Community. Decision record:
[ADR-0037](../adr/0037-session-sharing.md). Backlog: EP-SSH-07.

The user of an open SSH connection invites another member of the
organization to see it, and may let them type.

## Inviting

- Only the user of the connection invites, on an active SSH connection,
  from the **sharing pane** of the web terminal or from **Shared
  sessions** (`/shares`, which also lists connections opened with a native
  SSH client).
- The invitee is named by exact username; they must be an active member.
- Right: **observe** (default) or **control**; duration 1 to 480 minutes
  (default 60), never beyond the connection's own expiry.
- One invitation in force per invitee and connection.
- The user grants or takes back control at any time, and revokes. An
  administrator with `sessions:terminate` revokes too, and sees the
  invitations of any connection (`sessions:read`).

## Joining

- **Shared sessions** lists the invitations received; **join** opens the
  screen as it is (the last output first), then what follows.
- The invitee's console session must have its second factor.
- The invitee types only while they have control **and** their own
  access allows connecting to that account. Otherwise they observe, and
  the page says why. Everything else they send is dropped.
- The view ends when the invitation is revoked or expires, when the
  invitee loses their access or membership, when the connection ends, or
  when they leave.

## What is recorded

- The recording is the user's terminal: what the invitees see, and what
  their typing produces.
- A command line an invitee typed in carries `typed_by` (their user IDs)
  in the command list and in `session.command`. When the user and an
  invitee both typed in the same line, both are listed.
- Command policies apply to the invitee's keys as to the user's.

## Audit

| Event | When | Content |
| --- | --- | --- |
| `session.share.invited` | invitation created | actor: the user; `data.share_id`, `participant_id`, `participant`, `mode`, `expires_at` |
| `session.share.control_granted` / `control_withdrawn` | the user changed the right | the same |
| `session.share.revoked` | invitation revoked | actor: the user or the administrator |
| `session.share.joined` | the gateway started the view | actor: the invitee; `data.share_id`, `join_id`, `mode` |
| `session.share.left` | the view ended, once | the same, with `data.end_reason`: `share_revoked`, `share_expired`, `access_revoked`, `connection_ended`, `client_disconnected`, `too_slow`, `gateway_shutdown`, `monitor_unchecked` |

## API

| Route | Effect |
| --- | --- |
| `GET /orgs/{orgId}/connections/{connectionId}/shares` | the invitations of a connection: its user, or `sessions:read` |
| `POST /orgs/{orgId}/connections/{connectionId}/shares {username, mode?, expires_in_minutes?}` | `201` the invitation; `403` not the user; `409 CONNECTION_ENDED`, `SHARE_EXISTS`; `400` unknown member or mode |
| `PATCH /orgs/{orgId}/shares/{shareId} {mode}` | the user changes the right; `409 SHARE_ENDED` |
| `POST /orgs/{orgId}/shares/{shareId}/revoke` | the user, or `sessions:terminate`; idempotent |
| `POST /orgs/{orgId}/shares/{shareId}/tickets` | the invitee: `201 {ticket, expires_at}`, 30 s, `no-store`; `409 SHARE_ENDED` |
| `GET /orgs/{orgId}/my-shares`, `GET /orgs/{orgId}/my-connections` | the caller's invitations in force; the caller's open SSH connections |
| WebSocket `/terminal/ws`, first message `{"type":"join","ticket":…}` | `ready` (`mode: "join"`, `access`, `control_refused`), `access` when the right changes, `channel`, `resize`, `exit` (`reason`), `error`; output as binary messages; keys as binary messages while `access` is `control` |
| `POST /internal/v1/gateway/shares {ticket, client}` (gateway, mTLS) | redeems once, by the gateway that holds the connection only (`409 CONNECTION_ELSEWHERE`) |
| `POST /internal/v1/gateway/shares/{id}/heartbeat {org_id}` | `{continue, mode, control_refused, reason}` |
| `POST /internal/v1/gateway/shares/{id}/end {org_id, reason}` | records and audits the end once |

## Limits

- Several replicas: as live monitoring, a join reaching another replica is
  relayed to the one that holds the connection ([ADR-0038](../adr/0038-view-relay-between-gateways.md)).
- SSH only.
- No banner in the terminal itself; the sharing pane shows who is invited
  and connected.

## Tests

- Control plane: `internal/service/shares_test.go` (who invites, one
  invitation per invitee, single-use ticket, gateway that holds the
  connection, control refused without access then granted, mode change,
  revocation by the user and by an administrator, ends recorded once,
  `typed_by` checked).
- SSH gateway: `internal/proxy/live_test.go` `TestShareJoin` (observer's
  keys dropped, control on and off, keys attributed, end on revocation).
- End to end: `TestSSHThroughTheGateway` shares a web terminal with a
  second member on a real target (control refused, then granted by an
  access policy, a line typed by the invitee attributed, revocation).
- Console: `src/pages/Shares.test.tsx`.
