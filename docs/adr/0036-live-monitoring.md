# ADR-0036: Live monitoring through the gateway that records the connection

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0026](0026-web-terminal.md) (web terminal tickets),
  [ADR-0023](0023-session-recordings.md) (session recordings),
  [ADR-0006](0006-authorization-model.md) (authorization model)

## Context

The roadmap's P2 asks for live monitoring: an administrator watches an
open SSH session as it happens (EP-SSH-08, threat T19: abusive
surveillance by administrators). The specification asks for a separate
permission, a mandatory reason and an audit event
([SSH-AUDIT-AND-SESSION-CONTROL](../features/SSH-AUDIT-AND-SESSION-CONTROL.md)).
Three more constraints shape the design.

- **What is watched is what is kept.** A watcher must not see anything
  the recording would not hold, nor anything that bypasses it (keys typed
  by the user are not recorded, ADR-0023; they must not be shown either).
- **A view must not touch the session.** Nothing the watcher sends may
  reach the target; a slow watcher must never slow the user down.
- **A view can be withdrawn.** Losing the permission, or the console
  session, stops a view in progress, as termination does for a connection.

## Decision

- **A new permission, `sessions:monitor`,** given to organization
  administrators only (not to auditors, who replay recordings, nor to
  users). Installation administrators hold it through
  `installation:organizations:write`, as for termination.
- **A reason and a single-use ticket.** `POST
  /orgs/{id}/connections/{connectionId}/monitor-tickets {reason}` (1 to
  500 characters) answers a ticket (30 s, `Cache-Control: no-store`) for
  an active SSH connection only (otherwise `409 CONNECTION_ENDED`). The
  view is stored in `connection_monitors` (migration 0032) with the
  watcher, their console session, the reason and the hash of the ticket.
- **The gateway that holds the connection serves the view.** The console
  opens the gateway's WebSocket (`/terminal/ws`, as the web terminal) and
  sends `{"type":"watch","ticket":…}`. The gateway redeems the ticket at
  `POST /internal/v1/gateway/monitors` (mTLS): once, only by the gateway
  that holds the connection (`409 CONNECTION_ELSEWHERE` otherwise, and the
  ticket stays usable), only while the watcher's console session is open
  with its second factor and they still hold the permission. The view's
  start is audited then (`session.monitor.started`, with the reason).
- **The view is a copy of the recording.** The gateway wraps its recorder
  (`LiveRecorder`): output and resizes are shown only after they are
  written to the recording, never the user's keys. A connection that is
  not recorded cannot be watched (and is not opened, ADR-0023). Each
  channel keeps the last 256 KiB of output, sent first so the watcher
  sees the screen as it is; a watcher gets at most 256 chunks queued and
  is dropped (`too_slow`) rather than waited for. The view follows the
  connection's first open channel, then the next one.
- **Read-only.** Everything the watcher sends after the first message is
  read and discarded.
- **Checked again at each heartbeat.** The gateway asks
  `/monitors/{id}/heartbeat` at the connection heartbeat's pace; the
  control plane checks the session and the permission again and answers
  `continue`, or why not (`monitor_revoked`, `connection_ended`). On
  `connection_ended` the gateway lets the channels finish, so their last
  output is shown, and ends the view with them (or after 30 s). When the
  watcher cannot be checked (the control plane fails or cannot be
  reached) for more than 30 s, the view ends (`monitor_unchecked`): a
  view never goes on unchecked, unlike a connection, which tolerates a
  longer outage of the control plane.
- **Ended once, audited.** `/monitors/{id}/end` records the reason
  (`connection_ended`, `client_disconnected`, `monitor_revoked`,
  `too_slow`, `gateway_shutdown`, `expired`, `monitor_unchecked`) once, with
  `session.monitor.ended`. The actor of both events is the watcher;
  `data.user_id` is the user watched.
- **The console** shows a **watch** action on active SSH connections to
  those who hold the permission (`/admin/sessions/:id/live`): a reason,
  then a read-only screen drawn as the web terminal's, at the size of the
  user's terminal.

## Consequences

- The user watched is **not notified**: the product owner confirmed it
  on 2026-11-19. The threat model lists notification as optional; the
  audit log is the control: every view is attributed and has a reason.
- Only the gateway that holds the connection can serve its view (since
  [ADR-0038](0038-view-relay-between-gateways.md), other replicas relay to it). With
  several gateways behind one address, the console reaches one of them;
  a view of a connection held by another one is refused
  (`CONNECTION_ELSEWHERE`). Relaying views between gateways (NATS
  `bastion.session.<org>.<session>.io`, as the event catalog plans) is
  left to the HA work of P2.
- Native SSH connections and web terminals are both watchable: the view
  is taken from the recording, not from the client.
- Session sharing (an invitee who can be granted control) is a separate
  feature, EP-SSH-07.

## Edition

Community, as the parity matrix lists it.
