# ADR-0080: The installation's state for Operations & HA

- Status: Accepted (2026-11-21)
- Date: 2026-11-21
- Builds on: [ADR-0075](0075-premium-modules-and-module-grants.md) (premium
  modules and the module API), [ADR-0038](0038-view-relay-between-gateways.md)
  (gateway replicas), [ADR-0042](0042-site-connectors.md) (site
  connectors), [ADR-0043](0043-access-relay.md) (access relays),
  [ADR-0046](0046-panic-mode-implementation.md) (freezes), [ADR-0050](0050-audit-export.md)
  (audit export), [ADR-0012](0012-premium-boundary.md)

## Context

P4's Operations & HA (premium) answers what an operator asks of a
bastion that runs on several servers and sites: is everything up now, what
went wrong last night and for how long, and does our recovery plan work?
High availability itself (replicas of the control plane and gateways, a
PostgreSQL failover, a separate OpenBao) is in the core and never limited
by the license (ADR-0012). What the module adds is watching it over time:
incidents with a start and an end, recovery drills measured against an
objective, and a diagnostics bundle for support.

The module has its own database (ADR-0075) and never reads the core's. The
health of each part is scattered: the control plane's dependency checks,
the last time a gateway reported each connection it holds, the last time a
site connector or a relay link was seen, each audit export destination's
delivery, each directory's last run. With 400 organizations, each with
connectors, relays and directories, the module must read all of it in one
call.

## Decision

1. **One read of the whole installation.** `GET
   /module/v1/orgs/{system}/operations/state` answers, for the system
   organization only (`404` otherwise):
   - the replica that answered: its name, version and dependency checks
     (those of `/system/health`);
   - the license: status, edition, end, grace, seats;
   - the full freeze, if any;
   - each gateway identity holding connections: how many, and the last
     time it reported one (a gateway is seen only while it holds one);
   - each audit export destination: status, last delivery, failing since,
     backlog;
   - each organization: its connectors and when a gateway last saw them,
     its relays with their linked entry replicas and any key mismatch, its
     directories with their last run and last success, its last signed
     audit checkpoint, and how many freezes are active.

   It is names, statuses, counts and times only: never an address with
   credentials, an error text, a secret or a member's data. The module
   reads it once a minute; at 400 organizations it is a few hundred small
   queries, each in its organization's row security.
2. **The module acts on nothing.** It stops, restarts and changes nothing.
   A drill's failure is caused by an operator (stopping a gateway, failing
   the database over), the module measures detection and recovery. Its
   events go to the system organization's audit (`/audit`, category
   `access`, `bastionos.audit.operations_ha.*`).
3. **Who, and while entitled.** Only `module/operations-ha` uses the route,
   and only while the license entitles it. Once the license ends, the
   module keeps its incidents and drill reports, read-only.
4. **The console's operations** are core operations under
   `/system/operations/...`, forwarded to the module like the other
   modules' (ADR-0075), with the caller in the system organization:
   - the overview (the last state the module read and the open
     incidents), incidents, drills and their reports need
     `installation:operations:read`;
   - starting and ending a drill and downloading the diagnostics bundle
     need `installation:operations:manage`. Starting a drill and taking a
     bundle need the module entitled now; ending a drill does not.

   The bundle is served as an attachment with `X-Content-SHA256`, the
   digest of the bytes sent, which its audit event records.
5. **Permissions.** Two installation permissions are added:
   `installation:operations:read` (the system organization's administrator
   and auditor) and `installation:operations:manage` (its administrator).
   Like the other installation permissions, custom roles cannot hold
   them. No migration is needed.

## Consequences

- A replica that cannot reach the database answers the route with an
  error: the module records the control plane as unreachable, which is
  what a database failover drill measures.
- The state names one replica, the one that answered. Replicas behind a
  load balancer are seen over successive reads, by their name.
- A gateway holding no connection is not seen. Its loss is noticed when
  the connections it held stop being reported.
