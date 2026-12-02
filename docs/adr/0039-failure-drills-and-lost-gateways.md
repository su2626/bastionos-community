# ADR-0039: Failure drills, and connections of a lost gateway

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0038](0038-view-relay-between-gateways.md) (gateway
  replicas), [ARCHITECTURE §7](../architecture/ARCHITECTURE.md#7-high-availability)
  (statements on failures we make and test)

## Context

P2's exit criteria ask for failure tests "documented with measured
behaviour". ARCHITECTURE §7 makes statements about the loss of a
control-plane replica, of a gateway replica and of the PostgreSQL primary,
but nothing ran them on a stack with several replicas.

Writing the drills showed a gap. A gateway reports each open connection at
every heartbeat (`last_seen_at`) and records its end. A gateway that is
killed records nothing. Its connections stayed `active` in the console
forever: counted as open, offered to monitoring, sharing and termination.
The same happens when a gateway cuts its sessions after its
control-plane loss limit (15 minutes by default) and cannot record the
end, because the control plane is the thing it cannot reach.

## Decision

- **The control plane ends lost connections.** An open connection
  (`authorized` or `active`) that no gateway has reported for
  `BASTION_CONNECTION_LOST_AFTER` is ended as `failed` with the reason
  `gateway_lost`, and audited (`session.ended`) like any end. "Reported"
  means its last heartbeat, otherwise its start, otherwise its
  authorization.
  - The default is 16 minutes: one more than the gateways' default loss
    limit. A gateway that cannot reach the control plane for that long has
    already cut its sessions, so a control plane that comes back after a
    long outage only records what happened.
  - `0` turns this off, for installations whose gateways never cut
    sessions (loss limit `0`). The minimum is 2 minutes.
- **Every control plane looks every minute.** With several replicas, each
  connection is locked while it is ended (`FOR UPDATE SKIP LOCKED`), so a
  connection is ended once. At most 500 per organization per minute.
- **A gateway that comes back is told.** Its next heartbeat for a lost
  connection is refused (`CONNECTION_STATE`), so it closes the session,
  as for a termination. Its late end changes nothing: the first recorded
  end stays.
- **Late reports.** While the control plane cannot record them, the SSH
  gateway retries the end of a connection and the report of a recording
  in the background for 15 minutes (5 s, then up to 30 s between
  attempts), instead of a few seconds. Before, a recording uploaded
  during a database outage was stored but never listed, and the end was
  lost. A refusal (4xx) is final. A gateway that stops meanwhile loses
  them: the sweep above ends the connection. The recording's report is
  logged in full before the background retries start, so an operator can
  recover it from the gateway's log, as before.
  The database gateway's ends still rely on the sweep.
- **The console resolves at each request.** The web UI's nginx resolved
  the control plane and the SSH gateway once, when it started. A
  replica killed or replaced made the console answer `502` until nginx
  restarted, even with another replica up. It now resolves them at each
  request (cached 10 s) through the container's own resolvers
  (`NGINX_ENTRYPOINT_LOCAL_RESOLVERS`), and tries the next address when
  one cannot be reached. Helm passes fully qualified names
  (`clusterDomain`, default `cluster.local`), since nginx's resolver
  uses no search domain.
- **A database outage ends a session at its first command line.** Measured by the drills: an idle session stays open,
  but a command line that cannot be recorded ends its channel before its
  output is shown, as ADR-0025 decided (fail closed). We keep it: nothing
  runs on a target unrecorded. Queuing command records in the gateway
  until the database is back would keep sessions going, at the price of
  commands that a lost gateway never records. The product owner chose
  to keep it on 2026-11-19.
- **Failure drills.** `scripts/ha-drills.sh` runs
  `services/ssh-gateway/e2e` `TestFailureDrills` on the Compose stack with
  `compose.ha.yaml`, which now also adds a second control plane.
  - The second control plane answers on the same network name as the
    first one (an alias), so the gateways and the console reach either,
    and the other one while one is down.
  - Each drill kills or stops one component while sessions are open,
    measures what a user sees, and starts the component again: a control
    plane, an SSH gateway, then PostgreSQL.
  - The results are in [FAILURE-DRILLS](../quality/FAILURE-DRILLS.md).
    They are run before a release and after any change to heartbeats,
    connection state or the deployment files. They run on Compose, which
    any machine with Docker has. The same statements on kind (Helm) are
    left to the HA work that remains in P2.

## Consequences

- ARCHITECTURE §7 is corrected: a database outage does not leave
  established sessions untouched (see above), and audit events are not
  yet queued in JetStream.
- The console no longer shows connections of a lost gateway as open past
  the delay; they read as `failed`, `gateway_lost`.
- During a partition where a gateway still runs but cannot reach any
  control plane for longer than both delays, the gateway cuts its
  sessions at its own limit (unchanged), and the control plane records
  `gateway_lost`. Neither side keeps a session that the other believes
  ended.
- Login rate limits stay per control-plane replica (ADR-0009). With two
  replicas, a client gets up to twice the attempts. A shared limit
  needs Valkey, as planned.

## Edition

Community: high availability and its tests are part of the core.
