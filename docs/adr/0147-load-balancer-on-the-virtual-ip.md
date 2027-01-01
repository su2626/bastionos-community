# ADR-0147: A load balancer on the virtual IP, the client's address, and the gateways' peer link across hosts

- Status: Accepted (asked by the product owner for 1.6.0, 2026-12-18)
- Date: 2026-12-18
- Builds on: [ADR-0038](0038-view-relay-between-gateways.md),
  [ADR-0143](0143-active-passive-and-active-active.md),
  [ADR-0145](0145-virtual-ip-from-the-console.md),
  [ADR-0146](0146-everything-included.md)

## Context

With Enterprise Ultimate both full hosts serve (ADR-0143), but the virtual
IP sends every user to the host that holds it: the second host only waits.
Spreading users needs a load balancer, and two things it breaks unless they
are dealt with:

- every connection would come from the load balancer's address, so the
  access rules by network, the limits per source before sign-in and the
  audit would see one client;
- a live view (monitoring, a shared session) reaching the host that does
  not hold the session needs that host's SSH gateway to relay it to the
  other one (ADR-0038), across machines.

## Decision

1. **HAProxy on each full host** of "everything included"
   (`compose.ha-bundled.yaml`, image `haproxy` pinned), host network,
   root with `NET_BIND_SERVICE`, `NET_ADMIN` and `DAC_OVERRIDE` only,
   read-only. The control plane writes `haproxy.cfg` next to
   `keepalived.conf` (the `ha-vip` volume) when a virtual IP lists its host;
   a script in the container starts HAProxy, reloads it after a check when
   the file changes, and stops it when the file goes away. It listens on
   the virtual IP's ports (`transparent`: the address may be on the other
   host), so only the holder gets traffic.
2. **Passed as it is.** TCP mode: TLS and SSH end on the services, as
   without a load balancer. `balance source` keeps a client on one host;
   each host is checked on its SSH gateway's port, which a standby keeps
   closed: with Standard only the active host gets connections, with
   Ultimate every host that serves. The balanced ports are the SSH, RDP,
   database and site gateway ones (`BASTION_HA_BALANCED_PORTS`), plus 443
   and 80 when BastionOS serves HTTPS itself (`compose.ha-bundled-tls.yaml`).
   With an existing reverse proxy, the console's plain port joins them
   (see "The console behind an existing reverse proxy").
3. **The services listen on the host's own address** (`BASTION_HA_ADDRESS`)
   for the balanced ports, not on all addresses, so that HAProxy can take
   the same ports on the virtual IP. The ports come from the same
   variables as the published ones (`BASTION_HA_BALANCED_PORTS`).
4. **The client's address: PROXY protocol version 2.** HAProxy sends it to
   the gateways and Traefik. `libs/go/platform/proxyproto` reads it on the
   SSH, RDP, site-connector and database listeners, only from the
   addresses in `BASTION_PROXY_PROTOCOL_FROM` (the full hosts,
   `BASTION_HA_FULL_ADDRESSES`, written by `bastionos ha init`): a
   connection from them without a valid header is closed; any other
   connection is served as it is and its header, if any, is never read as
   one. Traefik reads it from the same addresses
   (`proxyProtocol.trustedIPs`), then passes the address on in
   `X-Forwarded-For` as before.
5. **The gateways' peer link across hosts.** Each SSH gateway is named
   after its host (`<node>-ssh-gateway`), listens for its peers on 8444
   (published on `BASTION_HA_ADDRESS`) and gives
   `https://<its host's address>:8444` as its peer URL. The peers check
   each other by the SSH gateway identity of the shared internal CA, not by
   name (ADR-0038).
6. **A standby writes its configurations too**, keepalived's and
   HAProxy's: before, a host that never served had none, and the address
   could not come to it.

Rehearsed on three machines with the release images: console and SSH
through the virtual IP and HAProxy, the audit keeps the client's address;
with Standard only the active host is in the backends; with Ultimate both
serve, and killing the host that holds the address brings the console and
writes back in 37 s; each host's gateway reaches the other's peer listener
with the SSH gateway identity.

### The console behind an existing reverse proxy (added 2026-12-30)

First left out: the operator's proxy was to reach each host. Pointed at
the virtual IP instead, which is the natural choice, it got a 503 after
every failover: the address stays on its host (ADR-0149), a standby by
then. `compose.ha-bundled-proxy.yaml`, loaded with `BASTION_TLS_MODE=proxy`,
adds `web` (`BASTION_WEB_PORT`) to the balanced ports:

- HTTP mode, not TCP: the console's nginx answers the operator's proxy
  directly too, so it cannot require a PROXY header. HAProxy adds the
  address of its client to `X-Forwarded-For`, and the control plane passes
  over the full hosts' addresses (`BASTION_TRUSTED_PROXIES`), then the
  operator's proxy, as before.
- Each host is checked on `GET /api/v1/system/health` through its console,
  not on its SSH port: a host whose control plane alone stopped leaves the
  console's servers too, with Ultimate as with Standard.
- The console listens on the host's own address and on the loopback.

## Consequences

- Open 8444 between the full hosts.
- A host's address, not the virtual IP, still reaches that host alone
  (administration, checks).
- Docker in rootless mode rewrites the source address of published ports:
  "everything included" needs rootful Docker, as its host network already
  does.
- The layout with services of your own (`compose.ha-hosts.yaml`) keeps
  its manual load balancer (docs/deployment/HA-TWO-HOSTS.md); the same
  `BASTION_PROXY_PROTOCOL_FROM` lets it pass the client's address.
