# ADR-0156: The hosts' NTP sources, chosen in the console

- Status: Accepted
- Date: 2026-12-21
- Builds on: [ADR-0095](0095-one-line-installer.md) (the `bastionos`
  command), [ADR-0145](0145-virtual-ip-from-the-console.md) (the console
  declares, the host applies)

## Context

Sessions, the audit chain, one-time codes, certificates and the license
all depend on the hosts' clock (a clock a day behind already makes the
license count as expired). An administrator must be able to say, in the
console, which NTP sources every host of the installation follows: the
organization's own servers (several addresses), or public pools when the
hosts reach the Internet. Nothing did it: each host kept whatever its
distribution set up.

The control plane runs in a container without the right to change the
host's clock or its files, and must not get one: a time daemon belongs to
the host, and two daemons adjusting one clock fight.

## Decision

1. **The setting.** One row for the installation (migration 0106,
   `time_sync_settings`): a mode, `host` (default: each machine left as it
   is, what every installation had before), `pools` (public NTP pools,
   `pool` in chrony) or `servers` (the organization's servers), and 1 to 10
   sources, each an IPv4 or IPv6 address (no zone, no port) or a DNS name,
   kept in lower case, without repeats. `GET` and `PUT
   /installation/time-sync`, with two new installation permissions,
   `installation:system:read` (administrators and auditors of the system
   organization) and `installation:system:write` (administrators). A
   change is audited (`bastionos.audit.installation.time_sync_changed/v1`,
   modes and sources before and after). Community: a clock is not an
   Enterprise function.
2. **The host applies it.** The `bastionos` command installs a systemd
   timer (`bastionos-ntp.timer`, every minute, at install, upgrade and
   apply, root only) that runs `bastionos ntp sync`: it reads the setting
   from the control plane (`controlplane timesync desired`, a line format:
   `mode …`, `source …`), checks every line again (mode among three,
   sources matching `^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$`, at most 10: a
   control plane that lies cannot put anything else in a root-owned file),
   and when the setting or the daemon changed:
   - **chrony** (its configuration found): the configuration's own
     `pool`, `server`, `peer` and `sourcedir` lines are commented out with
     a marker (`#bastionos-off# `), ours are appended between `# BEGIN
     bastionos` and `# END bastionos` (`server … iburst` or `pool …
     iburst`), and chrony is restarted. Mode `host` removes the block and
     the markers: the original file comes back byte for byte (a copy is
     kept once as `chrony.conf.bastionos-orig`).
   - **systemd-timesyncd**: a drop-in
     `/etc/systemd/timesyncd.conf.d/bastionos.conf` (`NTP=` the sources,
     `FallbackNTP=` empty, so that no other server is used), removed in
     mode `host`.
   - **neither**: nothing is installed; the host reports the error
     ("install chrony").
3. **The host reports.** Each run records one row per host (`time_sync_hosts`,
   `controlplane timesync report`): the daemon, whether it follows the
   console's sources, whether it is synchronized, the source it follows
   and its offset (from `chronyc -c tracking`, or `timedatectl`), and any
   error. The host is named by `BASTION_NODE` (high availability) or its
   short host name. The console shows the hosts, marks one silent for more
   than five minutes, and lets an administrator forget it (`DELETE
   /installation/time-sync/hosts/{node}`).
4. **Kubernetes.** The Helm chart has no host to change: the setting has
   no effect there and the nodes' own time synchronization applies.

## Consequences

- Nothing changes on an installation until an administrator picks
  `pools` or `servers`; picking `host` again gives each machine its own
  configuration back.
- A host where the command is not run as root (rootless Docker) does not
  get the timer: it shows as not reporting, and `sudo bastionos ntp sync`
  applies the setting by hand.
- Sources added in chrony's `confdir` files are not set aside; those in
  `sourcedir` directories are (the `sourcedir` lines are).
- The witness of "everything included" (ADR-0146) has no control plane: its
  clock stays as configured on it.
