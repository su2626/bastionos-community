# Live monitoring

**Availability:** Community. Decision record:
[ADR-0036](../adr/0036-live-monitoring.md). Backlog: EP-SSH-08.

An administrator watches an open SSH connection as it happens, read-only,
with a reason that the audit log keeps.

## Who may watch

- `sessions:monitor`, held by organization administrators (and by
  installation administrators through `installation:organizations:write`).
  Auditors and users do not hold it.
- The watcher's console session must be open with its second factor. Both
  are checked when the view starts and again at each gateway heartbeat
  (about every 5 seconds): a permission withdrawn or a session that ends
  stops the view, and so does a control plane that cannot check them for
  more than 30 seconds.

## Using it

1. **Connections** (`/admin/sessions`): an active SSH connection has a
   **watch** action (classic layout: **Watch**).
2. The page `/admin/sessions/:id/live` asks for the reason (1 to 500
   characters), then shows the user's screen at the size of their
   terminal: the last output first (up to 256 KiB per channel), then what
   follows. What the watcher types goes nowhere.
3. The view ends with the connection, when the watcher stops or leaves,
   when the permission is withdrawn, when the watcher cannot keep up, or
   when the gateway restarts. The page says why and offers to start again
   with the same reason.

## What is shown

The view is a copy of the recording ([SSH-RECORDINGS](SSH-RECORDINGS.md)):
output and terminal resizes, written to the recording first. Keys typed by
the user are not recorded and not shown. A connection that is not recorded
is not opened at all, so there is nothing that can be watched without
being kept. Native SSH clients and web terminals are watched the same way.
The view follows the connection's first open channel, then the next one.

## Audit

| Event | When | Content |
| --- | --- | --- |
| `session.monitor.started` | the gateway started the view | actor: the watcher; `data.user_id`, `username`: the user watched; `data.monitor_id`, `data.reason`; the connection as target |
| `session.monitor.ended` | the view ended, once | the same, with `data.end_reason`: `connection_ended`, `client_disconnected`, `monitor_revoked`, `too_slow`, `gateway_shutdown`, `expired`, `monitor_unchecked` or `relay_lost` |

The user watched is not notified, by the product owner's decision (ADR-0036).

## API

| Route | Effect |
| --- | --- |
| `POST /orgs/{orgId}/connections/{connectionId}/monitor-tickets {reason}` | `201 {ticket, monitor_id, expires_at}`, `Cache-Control: no-store`, ticket valid 30 s; `403` without `sessions:monitor`; `409 CONNECTION_ENDED` for a connection that is not an active SSH connection |
| WebSocket `/terminal/ws`, first message `{"type":"watch","ticket":…}` | the gateway's control messages: `ready` (`mode: "watch"`, `channel`, `cols`, `rows`), `channel` (the view moves to another channel; its backlog follows), `resize`, `exit` (`reason`), `error` (`code`: `UNAUTHENTICATED`, `CONNECTION_ELSEWHERE`, `CONNECTION_ENDED`); output as binary messages |
| `POST /internal/v1/gateway/monitors {ticket}` (gateway, mTLS) | redeems the ticket once, only by the gateway that holds the connection (`409 CONNECTION_ELSEWHERE`, ticket left usable), with the watcher checked (`401 UNAUTHENTICATED`); audits the start |
| `POST /internal/v1/gateway/monitors/{id}/heartbeat {org_id}` | `{continue, reason}`: `reason` is `monitor_revoked` or `connection_ended` when the view must stop |
| `POST /internal/v1/gateway/monitors/{id}/end {org_id, reason}` | records and audits the end once; idempotent |

## Limits

- Several replicas: a view reaching a replica that does not hold the
  connection is relayed to the one that does, over mTLS
  ([ADR-0038](../adr/0038-view-relay-between-gateways.md)); the replica
  reached keeps the view's heartbeats and end. A view of a connection held
  by a gateway of another identity is refused (`CONNECTION_ELSEWHERE`), and
  so is one whose holder has no peer address (`relay_lost` when the holder
  cannot be reached).
- SSH only. Database connections have their statements in the command
  records ([COMMAND-POLICIES](COMMAND-POLICIES.md)).
- Session sharing (an invitee, control by explicit grant) is separate:
  [SESSION-SHARING](SESSION-SHARING.md).

## Tests

- Control plane: `internal/service/monitors_test.go` (who may ask, reason,
  single use, gateway that holds the connection, heartbeat after the
  permission is withdrawn, ends recorded once and audited, ended
  connection).
- SSH gateway: `internal/proxy/live_test.go` (backlog then live output,
  resize, watcher's keys never relayed, end with the connection, even when
  the control plane learns of it first; withdrawn view; used ticket;
  connection elsewhere; watcher left unchecked for too long; bounded backlog; slow watcher dropped).
- End to end: `TestSSHThroughTheGateway` watches a web terminal on a real
  target through the stack (backlog, live output, keys ignored, end,
  ticket used once).
- Console: `src/pages/Live.test.tsx`.
