# ADR-0035: Ad hoc commands as ordinary connections, one per target

- Status: Accepted (2026-11-19;
  Community edition confirmed by the product owner, 2026-11-20)
- Date: 2026-11-19
- Builds on: [ADR-0026](0026-web-terminal.md) (web terminal tickets),
  [ADR-0025](0025-command-records.md) (command records),
  [ADR-0034](0034-command-policies.md) (command policies),
  [ADR-0024](0024-policy-actions.md) (policy actions)

## Context

The roadmap's P2 asks for ad hoc commands: one command sent to several
assets at once, each one's output shown, under the same access policies,
command control and audit ([ROADMAP](../planning/ROADMAP.md)). The
product owner likes JumpServer's ad hoc mode; JumpServer's job center
(commands and playbooks) is listed in the parity matrix as a product
decision. Three constraints shape the design.

- **No path around the gateway.** Every byte that reaches a target must go
  through a gateway that decides, records and checks it, as for a shell.
  A separate executor (a worker connecting to the assets itself) would be
  a second, less controlled access path.
- **The command must not come from the browser.** A page that can choose
  what a gateway runs is a page whose compromise runs anything on
  hundreds of servers. What runs must be what the control plane recorded.
- **Hundreds of targets.** The owner thinks in 400 assets; a run must
  tolerate slow and dead targets without holding everything up.

## Decision

- **A run is a record of the control plane.** `POST
  /orgs/{id}/adhoc-runs` takes a command (1 to 4,096 bytes, UTF-8, no
  NUL) and 1 to 500 distinct SSH accounts. Each account is decided now as
  a ticket would be (access policies, then the `connect` action), then
  checked against the command policies that apply to it for `ssh`
  (the same first-match evaluation as the gateway, with the shell
  splitting of ADR-0034). A refused target keeps why
  (`access_denied`, `action_not_allowed`, `command_policy` with the
  policy's name). The run is stored with the command as given (never
  shown) and with common secrets redacted (shown), and audited
  (`bastionos.audit.adhoc.run/v1`). Users need no new permission: what
  they may run is what their access policies allow.
- **Each target is an ordinary connection.** The console asks
  `POST /adhoc-runs/{id}/tickets` for terminal tickets of a new mode
  `exec` (ADR-0026), at most 50 per call, only for targets not refused
  and not yet opened, only in the console session that created the run.
  A ticket is tied to its run and target (`terminal_tickets.adhoc_run_id`,
  foreign key to the target). It is redeemed by the SSH gateway like any
  ticket, which decides the connection again (audited) and links it, or
  its refusal, to the target. The first ticket redeemed claims the target
  (`claimed_at`), in the same transaction as the ticket: a second ticket
  asked for the same target before the first was used runs nothing. The grant carries `mode: exec` and the
  run's command, read from the run: the gateway runs that, never anything
  from the browser.
- **The gateway runs the command without a terminal.** It checks the
  command against the grant's command policies and reports it before
  sending it (fail closed, ADR-0025), opens a session channel, sends
  `exec`, closes its input, records stdout and stderr (asciicast,
  ADR-0023), relays them to the WebSocket, then reports the exit status
  and sends an `exit` control message. Termination by an administrator,
  expiry and the heartbeat apply as to any connection. A gateway that
  does not announce `exec` is refused with `GATEWAY_OUTDATED`, so an
  older gateway never opens a shell for an exec ticket.
- **The browser drives the fan-out.** Tickets live 30 seconds, so the
  console asks for them only when it has a free place, and runs 10
  targets at a time; each target's output (escape sequences removed, at
  most 64 KiB shown) and exit status are shown as they arrive. Closing
  the page ends what runs (the gateway sees the WebSocket close); what has
  not started does not start.
- **History.** `GET /adhoc-runs` and `GET /adhoc-runs/{id}` list runs:
  one's own, or every run with `sessions:read`. A run shows each target's
  refusal or connection, the connection's state and the command's exit
  status, taken from the command record. The output itself is not stored
  twice: it is in each connection's recording.

## Edition

Ad hoc commands are in the Community core: they reuse the core's access
policies, gateway, recordings and command policies, and add no new trust
boundary. The parity matrix had listed the job center as "Premium (to
decide)"; the product owner confirmed the Community edition on
2026-11-20.

## Consequences

- No new access path: everything an ad hoc run does is a connection in
  the history, recorded, its command in the command records, ended like
  any other.
- A run of 500 targets opens 500 connections and 500 recordings; their
  number is bounded by the console's parallelism, not by the server.
  A server-side scheduler (runs that continue without the browser,
  playbooks, schedules) is out of scope; it would need its own decision
  about who runs what when nobody is watching.
- Command policies are checked twice for a run: when it is created (a
  refusal is shown at once and no connection is opened), and by the
  gateway on the grant's policies (a policy added in between still
  applies).
- Text inspection keeps its limits (ADR-0034): a command policy is not a
  sandbox.
