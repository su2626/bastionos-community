# ADR-0143: Active/passive, active/active and the lapsed license

- Status: Accepted (asked by the product owner, 2026-12-18)
- Date: 2026-12-18
- Amends: [ADR-0114](0114-one-instance-in-community.md) (the leases are
  kept by every build)
- Builds on: [ADR-0098](0098-community-core-and-enterprise-build.md) §6
  (a lapsed license), [ADR-0059](0059-gateway-drain.md) (the drain)

## Context

The editions (ADR-0098) sell active/passive high availability in
Enterprise Standard and active/active in Enterprise Ultimate, and promise
that, once a license has lapsed, high availability goes on with the
primary node alone. The license carries `ha-active-passive` and
`ha-active-active`, but nothing read them: the Enterprise build skipped the
instance leases of ADR-0114, so every Enterprise license, Basic included
and lapsed or not, ran every replica. ADR-0114 left the lapsed license to
the Enterprise build.

BastionOS manages no virtual IP. Kubernetes Services, a load balancer or
keepalived in front of the bastion choose an instance by its readiness
(`/readyz`), so whatever decides which instance serves must show in it.

## Decision

1. **Every build keeps the leases.** The mode of the installation decides
   what a lease answers (`leases.Policy`):

   | Mode | When | A second instance of a service |
   |---|---|---|
   | single | Community build; Enterprise build with neither feature (Basic, or a lapsed license, whose tier is Community) | waits for the lease at most two minutes, then fails (ADR-0114) |
   | standby | Enterprise build, `ha-active-passive` (Standard) | waits **on standby** without limit, and takes over when the active one stops (at once) or stops renewing (60 s) |
   | every | Enterprise build, `ha-active-active` (Ultimate) | serves; no lease is stored |

   The control plane reads the mode at each take or renewal, its own and
   each gateway's (`POST /internal/v1/gateway/lease`, which answers
   `409 STANDBY` for a standby). The core holds the mechanism and the
   modes; the Enterprise build maps the license to a mode
   (`ext.Extensions.LeaseMode`, from the license gate
   `licensing.Store.Opens`, 15 s cache, ADR-0111): the Community build has
   none and is always single. The gateways decide nothing: the same
   gateway is single, standby or active as its control plane answers. A
   mode that cannot be read (database down) answers an error, which a
   serving instance logs and retries: it keeps serving.

2. **A standby is alive and not ready.** While a service's setup waits on
   standby, `App.ServeStandby` serves its HTTP address: `/healthz` answers
   200 (Kubernetes does not restart it), `/readyz` and every other path
   answer 503 with status `standby` (Services, load balancers and
   keepalived leave it out). The `healthcheck` command counts a standby
   healthy (Docker). The SSH gateway takes its lease before it listens: a
   standby leaves the SSH port closed.

3. **An instance that loses its lease steps down** (`App.StepDown`),
   whatever the mode: readiness reports `draining`, no new connection is
   taken, the open sessions go on **until they end, with no time limit**,
   then the process exits (status 1) to be started again by its restart
   policy, on standby or to wait its turn. This happens when the license
   changes so that instances that all served must leave one (Ultimate
   lapsing, renewed as Standard, or Basic), or when an instance could not
   renew for 60 s and another took over. ADR-0098 §6 holds: the sessions
   are never cut, and high availability goes on with one active instance
   of each service. Before, an instance that lost its lease stopped at
   once (`App.Fail`).

4. **Nodes.** `BASTION_NODE` (1 to 63 of `a-z 0-9 - .`), set on the
   control plane and gateways of one machine, names that machine in the
   lease holder (`<node>#<instance>`). While the control plane's lease
   names a node, a gateway's lease goes only to a gateway of that node,
   and is taken at once from a gateway of another node. The machine whose
   control plane is active is then active as a whole, and a virtual IP
   that follows the active control plane's `/readyz` (keepalived) lands on
   a machine whose gateways serve. Without `BASTION_NODE` (one Kubernetes
   cluster), each kind's lease is independent.

## Consequences

- An Enterprise Basic installation, or one whose license lapsed, that ran
  replicas keeps one instance of each service; the others fail at start
  and are restarted, as in Community (ADR-0114).
- Enterprise Standard runs replicas as standbys: with Helm, a standby pod
  is Running and not Ready; the Service routes to the active one. Failover
  takes up to 60 s when the active instance dies without releasing its
  lease, at once on a clean stop. Sessions held by a lost instance are
  lost, as before (ADR-0039).
- Enterprise Ultimate is unchanged.
- In `compose.ha.yaml` (one machine), the second control plane shares the
  first one's network name: with Standard, a request that reaches the
  standby gets 503 (or a refused connection on the internal port). The
  file is for drills; a Standard installation on Compose uses two hosts,
  described in [HA-TWO-HOSTS](../deployment/HA-TWO-HOSTS.md) (keepalived,
  `compose.ha-hosts.yaml`, `BASTION_HA_HOSTS=yes` for the `bastionos`
  command, which then takes a standby host's upgrade as healthy).
- `service healthcheck --ready` fails on a standby, for keepalived; plain
  `healthcheck` (Docker) counts it healthy.
- An Enterprise installation whose license is not yet imported is single:
  replicas started before the import fail and are restarted, then serve as
  the license says. The kind and Compose drills import the license first.
- No migration: the holder's node is part of its name.
- A gateway logs in to OpenBao before it waits on standby, and nothing
  renews its token meanwhile. When it takes over with a token that expired,
  or is about to, it logs in again at once (fixed after 1.6.5: it stayed
  without OpenBao, so without stored secrets, for up to the token's
  lifetime).
