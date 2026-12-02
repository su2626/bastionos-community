# ADR-0059: Gateways drain their sessions when they are stopped

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Implements: the "graceful drain" of [ARCHITECTURE §6](../architecture/ARCHITECTURE.md)
  and the gateway drain of [ARCHITECTURE §7](../architecture/ARCHITECTURE.md#7-high-availability)

## Context

The SSH and database gateways run their listeners as background tasks of
the shared service entry point (`libs/go/platform/app`). On `SIGTERM`,
the entry point cancelled every background task at once, then let the
HTTP server wait `BASTION_DRAIN_DELAY` and stop. Every open SSH, SFTP,
web terminal, PostgreSQL and MySQL session was cut the moment the gateway
was asked to stop: a rolling update, a node drain or `docker compose
stop` ended the work of every user on that replica, although the Helm
chart already gave the gateways `shutdownTimeout: 300s` and
`terminationGracePeriodSeconds: 330` for this purpose. The STATUS row for
HA listed the gateway drain as `spec`.

## Decision

- **A drain phase before the stop.** A service registers drain functions
  with `App.OnDrain`. On the first `SIGTERM` (or interrupt), readiness
  reports `draining` (the replica leaves its Service or load balancer),
  the entry point waits `BASTION_DRAIN_DELAY` for that to take effect,
  then runs the drain functions under `BASTION_SHUTDOWN_TIMEOUT`.
  Background tasks keep running meanwhile and are cancelled once every
  drain function has returned. A second signal stops the service at once.
  A service without drain functions behaves as before.
- **What a gateway drains.** `libs/go/platform/drain.Gate` wraps the
  user-facing listeners (SSH, the SSH entry of relays, PostgreSQL, MySQL)
  and counts what they accepted until it is closed (for SSH, the
  connection, not each session: a connection without a session can open
  one again, as OpenSSH multiplexing does); the web terminal and
  file transfers of the console count each request. When draining, the
  listeners are closed (a new sign-in goes to another replica), the web
  endpoints answer `503`, and the gateway waits until nothing is open.
  The listener of site connectors, and the peer endpoint of live views,
  are not drained: they serve sessions that are open.
- **The end.** When the last session ends, the gateway stops at once. A
  session still open at the shutdown timeout is ended as before:
  `gateway_shutdown`, recording finalized and reported.
- **Settings stay where they were.** Helm: `drainDelay: 10s`,
  `shutdownTimeout: 300s`, `terminationGracePeriodSeconds: 330` for both
  gateways, so a session has five minutes to end. Compose: the default
  `BASTION_SHUTDOWN_TIMEOUT` (25 s) within `stop_grace_period: 40s`. An
  operator who wants longer sets both, the grace period above the drain
  delay plus the shutdown timeout.

## Consequences

- A rolling update or a node drain no longer cuts sessions that end within
  the shutdown timeout; users of a replica being replaced sign in again
  through another one, as before, only for what is longer.
- A replica being drained keeps its control-plane heartbeats, its
  recordings and administrative termination: nothing changes for an open
  session until it ends.
- A stop takes up to the shutdown timeout when a session is open (five
  minutes with Helm's defaults); a rolling update of gateways with long
  sessions is longer.
- Rehearsed by the Compose drill "SSH gateway stopped with a session
  open" ([FAILURE-DRILLS](../quality/FAILURE-DRILLS.md)).
