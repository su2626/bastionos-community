# ADR-0097: Terminal lines and file operations recorded before they reach the target

- Status: Accepted (2026-11-24)
- Date: 2026-11-24
- Builds on: [ADR-0024](0024-policy-actions.md) (actions, SFTP relay),
  [ADR-0025](0025-command-records.md) (command records, fail closed),
  [ADR-0039](0039-failure-drills-and-lost-gateways.md) (failure drills),
  [ADR-0049](0049-database-gateway-replicas.md) (statements refused when
  they cannot be recorded)

## Context

The product owner asked whether stopping a container of the stack (the
database, the logs, a gateway…) lets a user act without being audited or
recorded. BastionOS is meant to refuse rather than act without a trace
(ADR-0025, ADR-0039): an `exec` command, a database statement, a sign-in
and an administrative change are all recorded before they happen, and
are refused when they cannot be.

New audit drills (`scripts/audit-drills.sh`, below) stopped each container
of the Compose stack in turn while a user acted, then read on the targets
themselves what took effect and looked for its audit event. With
PostgreSQL or the control plane stopped, two actions took effect on the
target without any audit event:

- **A command typed at a terminal.** A terminal line was reported when
  the target echoed its end, so after Enter had reached the target. The
  report failed, the gateway withheld the output and ended the channel,
  but the command had run (`touch` created its file). ADR-0039's
  statement that "nothing runs on a target unrecorded" was true for
  `exec` commands and statements, not for terminal lines.
- **An SFTP operation.** Each file operation was reported when the target
  answered it. An upload, a removal or a rename reached the target, then
  its report failed and the channel ended: the file was written, removed
  or renamed with no record. The report of the interruption failed too and
  was only logged by the gateway.

Every other action was either refused or recorded, for every container
(results in [FAILURE-DRILLS](../quality/FAILURE-DRILLS.md#audit-drills)).

## Decision

- **A terminal line is recorded when Enter accepts it, before Enter
  reaches the target.** The gateway already waited, at each Enter, for the
  display to settle and read the line Enter would accept, to check it
  against command policies (ADR-0034). It now does so on every terminal
  channel, with or without policies, and reports that line before passing
  Enter on. A line that cannot be recorded is not run: Enter is not passed
  on and the channel ends. When the line ends, the display is read again
  as before: the same line is not reported twice; another line (a program
  that redrew it) is reported too.
- **An SFTP operation is recorded as `started` before the request reaches
  the target**, then its end with the same ID, as before. Every reported
  operation is covered: opening a file to read or to write, removal,
  rename, link, directory creation and removal, attribute changes. A
  request whose start cannot be recorded is not forwarded and the channel
  ends. The end completes the started record (outcome, bytes, end time),
  once (migration 0074: the outcome `started`, and the application may
  update those three columns of a row still `started`). Both reports are
  audited (`bastionos.audit.transfer.file/v1`, outcome `started`, then the
  end). A row left `started` is an operation whose end never came: the
  gateway was lost meanwhile. The console shows it as « commencé, fin non
  reçue ». The web file browser goes through the same relay.
- **Audit drills.** `scripts/audit-drills.sh` runs
  `services/ssh-gateway/e2e` `TestAuditDrills` on the single-node Compose
  stack with a real OpenSSH server, a real PostgreSQL server and a Grafana
  Loki receiving the audit export (`compose.audit-drills.yaml`, test
  only). For each container (PostgreSQL, control plane, OpenBao, object
  storage, NATS, Valkey, SSH gateway, guacd, database gateway, console,
  both retention jobs, Loki) it opens a terminal, an SFTP channel and a
  database session, stops the container, then signs in and runs a
  command, types a command, uploads and removes a file, runs statements in
  the open session and in a new one, and creates an asset. Once the
  container is back, an action that took effect on a target without its
  audit event fails the drill; so does a recording not stored, a chain
  reported `broken`, or an event recorded while Loki was down that never
  reaches it. Run before a release and after any change to reports, the
  relays or the deployment files.

## Consequences

- With the control plane or its database out of reach, a user at a
  terminal sees what they type, but Enter ends the channel: the line never
  runs. Before, its output was withheld but it ran.
- Every terminal line now costs one report to the control plane before it
  runs, and a wait for the display to settle (20 ms after the echo, at
  most 500 ms), even without command policies; it was already so with
  policies. An SFTP operation costs one more report, before it.
- Each SFTP operation has two audit events instead of one.
- What a terminal shows is still the only view: a line entered inside a
  paste without bracketed paste, or typed to a program that is not a line
  editor, is reported when it ends, as before. The session recording keeps
  what the terminal displayed.
- Out of scope, as for every bastion: a person who is root on the
  bastion's host can stop or change anything, the audit included. The
  answer is the audit export to a destination that person does not
  control (ADR-0050), and the signed checkpoints whose public keys are kept
  outside (ADR-0054).

## Edition

Community: auditing, recording and fail closed are core requirements.
