# ADR-0119: Addresses that are never targets

- Status: Accepted (2026-12-04); amended 2026-12-10 and 2026-12-19
- Date: 2026-12-04
- Builds on: [ADR-0005](0005-gateway-authorization.md)
  (gateways connect to the asset's address only),
  [ADR-0042](0042-site-connectors.md) (site connectors and their allow-list)

## Context

A gateway connects to the address an asset carries. Whoever may create or
edit an asset therefore chooses where the gateway connects, from inside
the deployment's network. `normalizeAddress` accepted any IP address or
host name: `127.0.0.1`, `::1`, `0.0.0.0`, `169.254.169.254` (the metadata
service of cloud instances), and the names of the stack's own services
(`openbao`, `nats`, `valkey`, `controlplane`, `postgres`). An
authenticated member with the right to manage assets could make a gateway
open connections to them: a server-side request forgery, blind for most
protocols (a port oracle, and what each protocol lets through).

The Discovery module already refused loopback, link-local, unspecified and
multicast addresses for what it finds (`usable()`); assets created by hand,
edited or imported had no such check, and nothing was checked at
connection time, so a host name could resolve to any of them.

A bastion reaches machines on private networks: RFC 1918 and unique local
addresses are its ordinary targets and are not refused.

## Decision

### 1. When an address is saved

`normalizeAddress` (asset creation, update and import) refuses, with
`libs/go/platform/targetguard.CheckHost`:

- loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`),
  link-local (`169.254.0.0/16`, `fe80::/10`) and multicast IP literals,
  and their IPv4-mapped IPv6 forms;
- `localhost` and any name under it.

The API answers 400 with a detail that names these classes. Host names of
the stack are not refused here: the control plane does not know how each
gateway reaches them, and a name tells nothing of what it resolves to.

### 2. When a gateway connects

Every direct connection to a target goes through one dialer,
`targetguard.DialContext`: SSH, SFTP, telnet, RDP and VNC
(`proxy.dialTargetWith`, the jump host included), PostgreSQL, MySQL,
Redis, MongoDB, Oracle and the Kubernetes API. It is the default of each
server's `Dial`, so a server built without one is guarded.

The check is made on the IP address the socket connects to
(`net.Dialer.Control`), after resolution: a name that resolves to a
refused address, or resolves differently from one lookup to the next
(DNS rebinding), is refused. The guard refuses:

- the classes of §1;
- the stack's own services, derived from what the gateway is configured
  with: the hosts of `BASTION_CONTROLPLANE_URL`,
  `BASTION_CONTROLPLANE_INTERNAL_URL`, `BASTION_OPENBAO_ADDR`,
  `BASTION_S3_ENDPOINT`, `BASTION_SSH_GUACD_ADDR`,
  `BASTION_GATEWAY_PEER_URL`, each `BASTION_DEPENDENCIES` entry (and
  `BASTION_DATABASE_URL`, `BASTION_NATS_URL`, `BASTION_VALKEY_URL`,
  `BASTION_REDIS_URL` if a gateway is given them). They are refused by
  name and by the addresses they resolve to, resolved again every 30
  seconds, each name with its own two-second deadline, apart from the
  connection's; a name that stops resolving keeps its last addresses.
  While a name never resolved (resolver out of reach), direct
  connections are refused and the name is tried again at the next one;
  a name the resolver says does not exist has no address to refuse. The
  refusal is by address, whatever the port;
- `BASTION_TARGET_DENY`: a comma-separated list of IP addresses, CIDRs and
  host names, for what the gateway is not configured with. The Compose
  file sets `postgres,valkey`; an unreadable entry keeps the gateway from
  starting.

`BASTION_TARGET_DENY_HOST=true` (amended 2026-12-10) also refuses the
gateway's own interface addresses, which serve its internal listeners
(health, metrics, web terminal, SQL workbench), and the gateways of its
default routes, which on a Docker bridge are the host that runs the
stack. It is off by default, for a gateway on the host's network whose
router is a target; the Compose file turns it on and lists `web`,
`ssh-gateway` and `db-gateway` in `BASTION_TARGET_DENY` besides
`postgres` and `valkey`. The host's other addresses (its LAN address)
stay reachable: a firewall rule (Docker's `DOCKER-USER` chain) keeps the
gateways' containers away from the host's services.

`BASTION_TARGET_DENY_IF_PRESENT` (amended 2026-12-19, after the pentest
of the 1.6.0 stack) lists the services of the stack that may not run in
an installation: the premium modules and their database job, the HTTPS
front, the portal's entry, the retention jobs, the HA pieces (HAProxy,
keepalived, etcd, the second replicas). Before, an asset could name a
premium module and the database gateway opened the TCP connection to it.
Each name is refused by name, and by the addresses it resolves to while
the service runs. It is resolved as an absolute name (`access-workflow.`),
so that no search domain of the host lends it a customer's address, and a
name that does not resolve, or a resolver that does not answer, holds no
connection back: a service that does not run has no address to refuse.
The names are resolved together, each with its own deadline. The Compose
file lists every service it can run, for both gateways and for the
control plane (hypervisor import).

`BASTION_TARGET_ALLOW_LOOPBACK=true` allows targets on the gateway's
loopback (and no longer refuses the stack's services found there), for
tests and development on one machine. It is off by default and the
gateway warns at startup when it is set. The other classes cannot be
allowed.

A refused connection fails like an unreachable target, without a crash:
the session ends with the reason `target_address_refused` (the Kubernetes
gateway, which connects per request, answers 502 and logs it), the gateway
logs the address and the class ("is a link-local address", "is the
BastionOS control plane (controlplane)"), and SSH, web terminal and
desktop users read that the asset's address is not one BastionOS connects
to. An existing asset with such an address stays in the inventory and
fails this way until its address is corrected.

### 3. What does not change

- Connections through a site connector: the connector dials at its site
  and applies its own allow-list (ADR-0042).
- A target behind a jump host is dialed from the jump host; the guard
  applies to the jump host's own address.
- Private, unique local, carrier-grade NAT and public addresses.

## Consequences

- An asset can no longer point a gateway at the loopback, at a cloud
  metadata service or at the stack's own services.
- Deployments where a gateway and a stack service share an IP address
  with a legitimate target (a load balancer in front of both) lose that
  target on direct connections; a site connector reaches it.
- Services of the stack that a gateway is not configured with must be
  listed in `BASTION_TARGET_DENY` (Compose does it; the Helm chart does
  not yet: an installation sets it to its database and cache hosts).
- Unit tests of the gateways, whose targets listen on the loopback, run
  with no guard installed: the default then refuses everything of §1 but
  the loopback. A gateway process always installs its guard at startup.
