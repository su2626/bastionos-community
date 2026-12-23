# ADR-0034: Command policies checked by the gateways on what they see

- Status: Accepted (2026-11-18)
- Date: 2026-11-18
- Builds on: [ADR-0025](0025-command-records.md) (command records),
  [ADR-0006](0006-authorization-model.md) (access policies)

## Context

EP-CMD-01 asks for command policies: patterns (exact, contains, regular
expression) that refuse, flag or allow commands, with priorities, scopes
and a simulation before enabling
([SSH-AUDIT-AND-SESSION-CONTROL](../features/SSH-AUDIT-AND-SESSION-CONTROL.md)).
The gateways already follow each command (ADR-0025): the command of an
SSH `exec` before it is sent, a terminal line as the terminal displayed
it, and the statements of database clients. Three things shape the
design.

- **A terminal line runs when Enter reaches the shell.** ADR-0025 reports
  a line once the editor accepted it, which is too late to refuse it.
- **Evaluation is on the path of every keystroke that ends a line.** A
  round trip to the control plane for each Enter would add latency and
  make the shell depend on the control plane's availability.
- **Text inspection can be bypassed.** Aliases, variables, scripts,
  encodings and programs that run commands from their input defeat any
  pattern. The spec asks that no absolute prevention be claimed.

## Decision

- **Model.** A command policy belongs to an organization: name,
  description, status, **priority** (1 to 1000), **action** (`deny`,
  `alert`, `allow`), **match** (`exact`, `contains`, `regex`), 1 to 50
  **patterns**, `ignore_case` (default on), protocols, and a scope of
  users and groups (none: every member) and nodes, assets and accounts
  (none: every account). Its **version** goes up with each change.
  Managed with `policies:read` and `policies:write`, like access policies,
  and audited.
- **Evaluation: first match wins.** Policies are tried by priority, then
  name; the first whose pattern matches the command decides. `allow` lets
  the command run and stops: it is an exception placed before broader
  rules. `alert` lets it run and flags its record (an audit event with the
  policy). `deny` refuses it. Nothing matching: the command runs and is
  recorded as before.
- **What a pattern is matched against.** The whole command and each of
  its parts, whitespace collapsed: for a shell line, the simple commands
  split at line breaks, `;`, `&`, `|`, parentheses, braces and command
  substitutions, each also read past what usually precedes a program
  (variable assignments, `sudo`, `env`, `nohup`, `time`, `nice`,
  `timeout`, `xargs`… with their options, a directory or a leading
  backslash on the program): `sudo -u app /sbin/reboot` matches `reboot`.
  For SQL, the text without its comments and each statement, read as the
  server's dialect reads literals and comments (PostgreSQL or MySQL;
  MySQL's executable comments are kept). Regular expressions use RE2
  (linear time, no backtracking), at most 1,024 bytes each.
- **The gateway decides, from the grant.** The control plane selects the
  policies that apply to a connection when it decides it (active, for
  the protocol, naming the user or one of their groups or nobody, the
  account, its asset, one of its nodes or nothing) and hands them over
  with the grant, in order, which the gateway keeps for policies of the
  same priority. A policy written for users who have all left the
  organization applies to nobody, never to every member. A disabled group carries its denies and
  alerts, never its allows. The gateway compiles them and evaluates each
  command locally; a set it cannot compile refuses the connection. A
  change applies to connections opened afterwards.
- **SSH: refused before it runs.**
  - `exec`: checked before it is sent; refused, the target never sees it,
    the user gets the policy's name on stderr and exit status 126.
  - Terminal: when the user presses Enter on a line a shell is reading
    (a line editor with bracketed paste, or any typed line without one),
    the gateway holds Enter until the display has settled (the echo of
    what was typed, at most 500 ms), reads the line as displayed and
    checks it. Refused, Enter is never sent: the line is cleared on the
    target (Ctrl-C to a line editor, Ctrl-U to the terminal's own line
    editing), the user sees which policy refused it, and the rest of the
    same write is dropped. Keystrokes typed ahead after an accepted Enter
    wait for its answer, so that the next line is read from a settled
    display.
    Output that ends a row while the user types (the messages of a login,
    a background job) does not end their line: it is checked with what was
    typed before, as displayed when every part was, otherwise as a line
    typed without echo. The first line of a channel waits for its own echo
    (at most 500 ms more), not only for the display to settle.
  - A shell without a terminal shows no lines to check: when a deny
    applies to the connection, it is refused.
- **Records.** A command a policy matched keeps the policy's ID, name,
  version and action (`commands.policy_*`), so a deleted or changed
  policy leaves its records readable. A refused command is recorded and
  audited (`bastionos.audit.session.command/v1`, outcome `failure`); it
  never has an exit status. The decision event of the connection lists
  the policies (ID and version) it carried.
- **Simulation** (`POST /orgs/{org}/command-simulation`) evaluates a
  command as a gateway would, for a user and an account when given, and
  returns every policy that matches, in order, marking the one that
  decides. Disabled policies can be included, to test one before enabling
  it: they are listed but never decide.
- **Databases**: the same rules, evaluated on the statements the database
  gateway already reads (ADR-0032, ADR-0033), each checked whole before it
  is sent. A refused PostgreSQL message is replaced by one the server
  refuses with the policy's name (a `DO` block raising SQLSTATE 42501 for
  a query, a statement that fails to parse for a `Parse`), so that the
  error takes its place among the server's answers, pipelining included;
  answering it from the gateway would put it out of order. MySQL answers
  one command at a time, so the gateway answers a refused one itself
  (error 1227). A MySQL statement over 16 MB, which the gateway does not
  hold whole, is refused when a deny applies.

## Alternatives considered

- **Evaluating each command at the control plane.** One place, always
  current, but a round trip on every Enter and a shell that stalls when
  the control plane does. The grant already carries what a connection may
  do (ADR-0024); policies join it.
- **Deny wins, as for access policies.** Simpler to reason about for
  denies alone, but no exceptions: "deny `reboot` everywhere, except for
  ops on lab servers" needs an allow that wins. First match by priority is
  what administrators of command filters expect, and the simulation shows
  which policy decides.
- **Approval of a command by another person** (EP-CMD-01's "approval
  where safely supported"): it holds a shell open while someone else
  answers, and belongs with the approval workflow (P4). Not now.
- **Reconstructing the line from keystrokes** to check it before the echo
  arrives: rejected in ADR-0025 for the records (passwords, completion,
  history), and the same applies here; waiting for the echo keeps one
  view of the line.

## Consequences

- This is text inspection, not a sandbox. Variables (`x=rm; $x -rf /`),
  quoting the program's name (`"rm"`, `r\m`), encodings piped to a shell,
  scripts, `sh -c '...'`, other programs doing the same thing, and
  anything run from a full-screen program pass a pattern that does not
  foresee them; the test suite lists them
  (`cmdpolicy.TestKnownBypasses`). Host-side least privilege and auditing
  remain the reference. Unanchored patterns see more and refuse more
  (`echo "rm -rf /"` too).
- SQL built at run time (dynamic SQL, functions, procedures, triggers,
  events) is not seen; nor an identifier written another way. Database
  grants remain the reference.
- Commands read by a program from its input are not checked: `ssh host
  sh` then typing, a here-document, a script piped to `ssh host bash`.
  The `exec` itself is.
- A line typed ahead while a command still runs past 500 ms is read
  without a settled display, and may not be checked; nor a line a full-
  screen program sends to a shell.
- A connection keeps the policies it was opened with until it ends (at
  most its grant's lifetime).
- Gateways older than this change ignore the policies of a grant: upgrade
  them with the control plane.
