# ADR-0149: Stepping down without cutting sessions, serving again, and site links on every host

- Status: Accepted
- Date: 2026-12-19
- Builds on: [ADR-0059](0059-gateway-drain.md),
  [ADR-0143](0143-active-passive-and-active-active.md),
  [ADR-0145](0145-virtual-ip-from-the-console.md),
  [ADR-0146](0146-everything-included.md)

## Context

In active/passive (Enterprise Standard), the services of one machine are
active or on standby together (ADR-0143): when the control plane's lease
goes to the other machine, by "Test the failover" (ADR-0145) or because it
expired, the gateways of the first machine lose theirs and step down: no
new connection, the open sessions go on until they end.

The test of the 1.6.0 release found two faults in that:

1. The control plane that gave its lease up stopped at once and started
   again on standby, which serves only its health. The gateways of its
   machine then reached no control plane for their open sessions:
   heartbeats and command records failed, and the sessions were cut. The
   failover test cut what it promised to keep.
2. A gateway that stepped down drained until its last connection ended,
   its listeners closed, even when its machine became the active one again
   meanwhile. When the other machine then stopped, no host had an open SSH
   port: the load balancer (ADR-0147) had no server, the installation was
   down until the gateway was restarted by hand.
3. In active/active (Ultimate), a site gateway reached through the virtual
   IP had all its links on one host: the load balancer chose the host by
   the client's address, and a site gateway has one. A session that
   reached the other host found no link to the site.

Replaying "Test the failover" with the first two fixed showed a third
cause: the virtual IP followed the active control plane, and every
connection that came through it ends when the address moves, whatever the
services behind do.

## Decision

1. **A control plane on a named machine (`BASTION_NODE`) that steps down
   serves on while the gateways of its machine call it.** Its readiness
   reports "draining" (the virtual IP and the load balancer leave it), and
   its drain waits until no gateway has called its internal API, its lease
   requests aside, for 45 s: gateways report each open connection every few
   seconds and their site links every 30 s. It then exits and starts again
   on standby. Without `BASTION_NODE`, gateways reach any control plane and
   it steps down as before.
2. **An instance that steps down takes its lease again when it can.**
   While it drains, it tries to take its lease again: every 5 s for a
   gateway, from the lease's TTL on for a control plane, so that the one
   that took over holds it first. When it gets it, its machine is the
   active one again: it serves again instead of exiting. `app.App.Resume`
   ends the step-down (readiness ready again, the drain functions' context
   cancelled); `drain.Gate.Resume` ends the gate's draining, and
   `drain.Gate.Serve` opens the gateway's listeners again on the same
   addresses. The sessions that went on stay counted.
3. `lease.Keeper.Keep` holds the loop: renew, step down when lost, take
   again, serve again. The SSH and database gateways and the control plane
   use it.
4. **Behind HAProxy, the virtual IP stays where it is.** When HAProxy takes
   the virtual IP's ports (ADR-0147, "everything included"), keepalived
   tracks this host's HAProxy (`127.0.0.1:8405/healthz`, an HTTP monitor
   frontend) instead of the control plane's readiness, with `nopreempt`:
   the address stays on a host whose HAProxy answers, whichever host is
   active, and HAProxy sends each new connection to one that serves.
   Without HAProxy (the operator's own services, ADR-0145) the address
   still follows the active host.
5. **A failover request is read once.** "Test the failover" hands the
   lease over once; a control plane that serves again does not hand it
   over again.
6. **Site links spread over the hosts (Enterprise).** The SSH gateway's
   keepalives on a site link name its replica (`BASTION_GATEWAY_INSTANCE`)
   and say whether it is stopping. A site gateway whose links all end at
   the same replica opens an idle one again, after 15 s, then waiting twice
   as long each time it lands on the same one, up to 15 min; it leaves a
   replica that stops once the link is idle. The load balancer sends the
   connector port round the hosts (`balance roundrobin`), so a link opened
   again reaches the other host. Gateways that do not name themselves
   (before 1.6.0) are left as they are.

## Consequences

- "Test the failover" keeps the open sessions of the machine that gives
  up its role, as ADR-0145 said, those that came through the virtual IP
  included. The control plane of that machine stays up, not ready, as
  long as they last.
- With HAProxy, the virtual IP may stay on the standby host: losing that
  host then ends the connections that came through it, as losing the
  host of the virtual IP does in active/active.
- A machine that becomes the active one again while it still drains opens
  its ports within seconds: the next failure has a host to go to.
- Both control planes run their background tasks while the first one
  drains, as they do in active/active: these already allow several
  instances.
- A step-down that ends because the lease came back logs "serving again".
