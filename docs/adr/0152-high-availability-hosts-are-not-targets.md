# ADR-0152: The high availability hosts and their virtual IP are not targets

- Status: Accepted
- Date: 2026-12-19
- Builds on: [ADR-0119](0119-target-address-guard.md),
  [ADR-0145](0145-virtual-ip-from-the-console.md),
  [ADR-0146](0146-everything-included.md)

## Context

The target address guard (ADR-0119) refuses the gateway's own addresses,
its container host and the services of its stack. With high availability
on several machines, the other full host, the witness and the virtual IP
are BastionOS too, but none of them is the gateway's container host: a
user allowed on any asset of the LAN could open a session to their SSH,
PostgreSQL, etcd, OpenBao or HAProxy ports through the bastion (security
review of 19/12, G4).

Their addresses are known in two places: `BASTION_HA_NODES` in the shared
`.env` of "everything included" (ADR-0146, the witness among them), and the
virtual IP row the console keeps (ADR-0145), which also names the address
of each host that holds it. The second one changes without a restart.

## Decision

1. The guard refuses each address of `BASTION_HA_NODES` and
   `BASTION_HA_WITNESS` (`name=address`), as a high availability host.
2. `BASTION_TARGET_DENY_FILE` names a file of IP addresses and CIDRs (one
   per line, `#` comments) that the guard reads again when it changes
   (looked at every 5 s). A missing file refuses nothing; an unreadable
   one keeps what was read before.
3. In `compose.ha-hosts.yaml`, each control plane writes `target-deny` in
   the `ha-vip` volume, next to `keepalived.conf`: the virtual IP and the
   address of every host it lists; removed with the virtual IP. The SSH
   and database gateways mount that volume read-only and read it; the
   control plane reads it for its own outbound guard.

## Consequences

- A session to another BastionOS machine of the installation, or to the
  virtual IP, is refused like one to the gateway's own host.
- An operator who also keeps BastionOS machines as assets (to administer
  them through the bastion) must use another bastion or the host console:
  the same rule as for the gateway's own host.
