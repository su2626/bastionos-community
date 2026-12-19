# ADR-0145: The virtual IP from the console, checks and failover on demand

- Status: Accepted (design approved by the product owner, 2026-12-18)
- Date: 2026-12-18
- Builds on: [ADR-0143](0143-active-passive-and-active-active.md) (leases,
  standby, `BASTION_NODE`), [ADR-0144](0144-joining-a-host.md) (joining a
  host)

## Context

The second step of high availability "in one click" (ADR-0144): once two
full hosts run, the virtual IP that users reach must follow the host that
serves, without anyone writing `keepalived.conf` on each machine. The page
must also tell whether the installation can fail over, and let an
administrator test it.

BastionOS does not hold the address itself: VRRP needs root and the host's
network, which the services never get. keepalived does it, as in the guide
of ADR-0143, but configured from the console.

## Decision

1. **Where the settings live.** One row, premium migration 0005
   (`ha_vip`): the address with its prefix, the VRRP router ID, and for
   each full host its interface and its own address. `PUT` and `DELETE
   /installation/ha/vip`, permission `installation:ha:manage`, audited
   (`admin.change`, `ha_vip` `set` / `clear`). Every listed host must be a
   full host of the installation; the values are validated (IPv4 and
   prefix, interface name, distinct addresses) before they are kept and
   again before they are written to a file. Clearing stays open when the
   license lapses, so that the address can always be let go.
2. **Who writes keepalived's configuration.** Each control plane renders,
   every 5 seconds, its own machine's share into
   `BASTION_HA_KEEPALIVED_DIR/keepalived.conf` (a volume, written to a
   temporary file then renamed, mode 0600), and removes it when no virtual
   IP lists its host. VRRP in unicast between the listed addresses, state
   `BACKUP` everywhere with priority 100, plus 50 while the track script
   passes (failing until its first run, `init_fail`); no VRRP password (unicast peers, and VRRPv3 has none).
3. **The keepalived container.** A new image, `bastionos/keepalived`
   (Debian, keepalived, curl), in `compose.ha-hosts.yaml` only:
   `network_mode: host`, root with `NET_ADMIN`, `NET_RAW`,
   `NET_BROADCAST`, `DAC_OVERRIDE`, `SETUID` and `SETGID` only, read-only root file system,
   the volume mounted read-only. Its entrypoint waits for the file, checks
   it (`--config-test`), starts keepalived, reloads it on change and stops
   it, letting the address go, when the file disappears. The only script
   is the image's: `curl` on the control plane's `/readyz`
   (`BASTION_HA_CHECK_URL`), which answers 503 `standby` on a standby, so
   the address follows the active host (Standard), or stays where it is
   among ready hosts (Ultimate). Behind HAProxy (ADR-0147) the address
   stays on a host whose HAProxy answers instead (ADR-0149). The image
   runs as root by necessity: the Dockerfile carries a Trivy exception
   for DS002 with that reason.
4. **Checks.** `GET /installation/ha` adds five verdicts: at least two
   full hosts heard in the last minute, the same version on every host
   heard, exactly one active host (any number in active/active, where no
   lease is held and every host heard shows active), the shared files
   published to OpenBao, and a virtual IP that lists every full host.
5. **Failover on demand.** `POST /installation/ha/failover`, browser
   session and a second factor, Enterprise Standard: refused with `409
   NO_STANDBY` unless another full host was heard in the last minute;
   audited (`ha_node` `failover`). The control plane that answers replies
   202, then gives its lease up (`lease.Keeper.Handover`) and steps down
   (`App.StepDown`: no new connection, open sessions go on until they end,
   then exit and restart on standby). A standby takes the lease within
   seconds, its gateways follow at their next renewal, and keepalived moves
   the address once the old host's `/readyz` fails twice.

Rehearsed with two containers on one bridge network (the image's
entrypoint, the rendered configurations): the address goes to the ready
host, moves within about 3 s when the other becomes ready and this one
not, is let go when the configuration disappears, and a changed
configuration reloads.

## Consequences

- No file to write by hand on the hosts: the guide's manual keepalived
  stays for those who run their own (leave the virtual IP unset).
- The release publishes one more public image; its package must be made
  public on ghcr like the others.
- The virtual IP needs both hosts on one network segment; in a cloud that
  forbids VRRP, use the provider's load balancer on `/readyz` instead.
- Not covered here: HAProxy spreading the load in Ultimate, the witness
  and the replicated shared services (the next step).
