# ADR-0151: Only the expected lines in the keepalived and HAProxy configurations

- Status: Accepted
- Date: 2026-12-19
- Builds on: [ADR-0145](0145-virtual-ip-from-the-console.md),
  [ADR-0147](0147-load-balancer-on-the-virtual-ip.md)

## Context

The control plane writes `keepalived.conf` (ADR-0145) and `haproxy.cfg`
(ADR-0147) into volumes that the `keepalived` and `haproxy` containers
read. Both run on the host's network with network capabilities, and
keepalived runs its scripts as root. Their entrypoints only asked the
program itself whether the file was valid (`keepalived --config-test`,
`haproxy -c`).

A control plane that is taken over, or a bug in its generator, could then
write a `notify_master`, another `vrrp_script`, an `include`, a HAProxy
`program`, an `external-check` or a `lua-load`: valid configurations that
run commands as root on the host. The control plane is a network service;
the host is not its to command (security review of 19/12, G3).

## Decision

1. Each entrypoint keeps a list of the lines the control plane's generator
   writes, as anchored regular expressions on the trimmed line (keywords,
   names `bastionos-…`, `fe_…`, `be_…`, IPv4 addresses, ports, numbers). A
   file with any other line is refused and the running program keeps its
   last configuration; the refused line is logged. The shared file is
   first copied into the container's own storage, and that copy is the one
   checked, then loaded: a file changed in between is never run.
2. keepalived may run only the two track scripts of the image:
   `curl` on `127.0.0.1:<port>/healthz` (HAProxy, ADR-0149) and
   `/usr/local/bin/bastionos-ready`. No `notify`, no other script, no
   `include`, no `$` variable.
3. HAProxy may only bind, balance and check TCP servers given by IPv4
   address and port with the fixed `default-server` line. No `program`,
   `external-check`, `lua-load`, `setenv`, environment variable or option
   the generator does not write.
4. The program's own check still runs after the list.

A change to a generator (premium `enterprise/controlplane/ha`) that writes a
new kind of line must change the list in the same release; the premium
tests dump generated configurations, which must pass it.

## Consequences

- A control plane can at worst move the virtual IP or the load balancing
  between the addresses it already serves; it can no longer run a command
  as root on the host.
- An operator who edits these files by hand is held to the same lines.
