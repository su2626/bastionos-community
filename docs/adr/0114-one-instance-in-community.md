# ADR-0114: One instance of each service in Community

- Status: Accepted (asked by the product owner, 2026-11-29)
- Date: 2026-11-29
- Builds on: [ADR-0038](0038-view-relay-between-gateways.md),
  [ADR-0098](0098-community-core-and-enterprise-build.md),
  [ADR-0111](0111-no-enterprise-code-in-the-core.md),
  [ADR-0113](0113-organizations-made-by-the-enterprise-build.md)

## Context

Community runs on one node; high availability is Enterprise Standard
(active/passive) and Ultimate (active/active). Nothing in the core checked
it: `compose.ha.yaml` and the Helm chart (two replicas of each service by
default) ran a second control plane and second gateways with the
Community images, and the SSH gateway's replicas linked themselves for
live views (ADR-0038). The product owner asked on 2026-11-29 that high
availability, like several organizations (ADR-0113), leave Community
before the core is published.

## Decision

1. **Leases.** Each service of a Community installation serves as one
   instance, the one holding its kind's lease: `controlplane`,
   `ssh-gateway`, `db-gateway` (table `instance_leases`, migration 0083).
   A lease lasts 60 seconds (`lease.TTL`) and is renewed every 20; it is
   released at shutdown. The control plane takes its own from the
   database; a gateway takes its kind's through the gateway API
   (`POST /internal/v1/gateway/lease`), the kind being that of its mTLS
   identity, never what it sends. A second instance waits for the lease
   at most two minutes (the time for a stopped instance's lease to
   expire), then fails: the service does not start. An instance that
   finds its lease taken while it serves (it could not renew it for a
   minute and another took it) stops (`App.Fail`). The refusal answers
   `409 SINGLE_INSTANCE`.
2. **The Enterprise build runs replicas.** `ext.Extensions.Replicas`, set
   by the Enterprise builds of the control plane and both gateways, skips
   the lease; the Enterprise control plane gives every gateway its lease.
3. **The links between replicas are the Enterprise build's.** The SSH
   gateway's peer listener and the relaying of live views to the replica
   that holds a connection are set up by the Enterprise build
   (`BASTION_GATEWAY_PEER_ADDR`, `BASTION_GATEWAY_PEER_URL`, which a
   Community gateway ignores with a warning). The link itself (the peer
   listener, its dialer and the passing of a view's messages both ways)
   is in the Enterprise build too; the core keeps only the two ends of a
   view, its life on the replica the viewer reached
   (`proxy.ViewRelay`) and its serving on the holder
   (`proxy.Server.ServePeerView`), as it keeps the routing through a site
   connector (ADR-0111).
4. **Deployment.** The Helm chart has one replica of each service by
   default and replaces a single replica by stopping it first (the new
   pod takes the lease the old one gives up); `compose.ha.yaml`, the
   drill scripts (`ha-drills.sh`, `ha-kind.sh`) and the chart's
   `replicas` above 1 are for the Enterprise images, as
   `compose.enterprise.yaml` is (ADR-0111 §1). The kind drills run in
   `bastionos-premium` with the Enterprise images.

## Consequences

- A Community installation that ran `compose.ha.yaml` or two replicas in
  Helm keeps one instance of each service after the upgrade; the others
  fail at start and should be removed (drop `compose.ha.yaml` from
  `COMPOSE_FILE`, or set `replicas: 1`).
- A fork can remove the leases, as any check of the core; the license of
  the core forbids using a copy in which the license checks are removed
  or circumvented (ADR-0112). The Enterprise build's replicas stay its
  own: the peer links are not in the core.
- The Enterprise build does not yet hold a lapsed license to one node
  (ADR-0098 §6 says high availability then runs on the primary node
  only); that is the Enterprise build's to add.
