# Command policies (EP-CMD-01)

Status: **implemented** for SSH (commands of `exec` channels, lines typed
at a terminal, the web terminal) and for the statements of PostgreSQL,
MySQL and MariaDB clients ([ADR-0034](../adr/0034-command-policies.md)).

**Availability:** Community. Part of the core; no premium license.

Command policies refuse, flag or explicitly let through the commands
users run through the gateways. They are checked on the gateway's view of
each command, the same view as the command records
([SSH-COMMANDS](SSH-COMMANDS.md)): this is text inspection, not a
sandbox (§7).

## 1. Model

| Field | Meaning |
|---|---|
| `name`, `description` | Name unique per organization regardless of case. |
| `status` | `active` or `disabled`; a disabled policy does nothing, but can be simulated. |
| `priority` | 1 to 1000. Policies are tried lowest first, then by name regardless of case, then ID; **the first that matches decides**. The control plane sets this order and the gateway keeps it. |
| `action` | `deny`: the command never reaches the target. `alert`: it runs, and its record and audit event carry the policy. `allow`: it runs and evaluation stops (an exception placed before broader policies). `review`: the command waits until a reviewer approves it (§3a, [ADR-0076](../adr/0076-command-review.md)); SSH only. |
| `review` | For `review` only: `users` and `groups` who may approve (at most 50 of each, at least one), and `minutes`, the longest wait (1 to 30, default 5). |
| `match` | `exact`: the command or one of its parts equals a pattern. `contains`: contains it. `regex`: an RE2 regular expression (linear time) matches it. |
| `patterns` | 1 to 50, at most 1,024 bytes each. An invalid regular expression is refused with the reason. |
| `ignore_case` | Default `true`. |
| `protocols` | `ssh`, `postgresql`, `mysql`, `redis` (a Redis command, matched as a whole: [ADR-0060](../adr/0060-redis-gateway.md)), `mongodb` (a MongoDB command as recorded, `<name> <database> <document>`, matched as a whole: [ADR-0064](../adr/0064-mongodb-gateway.md)), `sqlserver` (T-SQL, split at `;` and at line breaks: [ADR-0065](../adr/0065-sqlserver-gateway.md)), `kubernetes` (a Kubernetes request as recorded, `delete deployments.apps/web -n prod`, matched as a whole, and the command of an `exec` after ` -- ` also as a shell line, so that a rule refusing `rm -rf` over SSH refuses it in a pod: [ADR-0072](../adr/0072-kubernetes-gateway.md)); empty for all. |
| `subjects` | Users and groups, at most 100; **none: every member**. When every user a policy named leaves the organization, it applies to **nobody** (`everyone` false), not to every member, until it names subjects again. |
| `targets` | Nodes (every asset below them), assets and accounts, at most 100; **none: every account**. |
| `version` | Starts at 1, goes up with each change; command records keep it. |

A node or an account named by a command policy cannot be deleted (`409`),
as for access policies. Deleting an asset takes it, and its accounts, out of
the policy; one that names nothing else is deleted with it, rather than
applying to every account (ADR-0164). A disabled group carries its denies and
alerts, never its allows.

## 2. What a pattern is matched against

Whitespace is collapsed (`rm   -rf /` is `rm -rf /`). For a shell line,
the whole line, then each simple command: the line is split at line
breaks, `;`, `&&`, `||`, `|`, `&`, parentheses, group braces, `` `…` ``
and `$(…)` (outside quotes). Each part is also read past what usually
precedes a program: variable assignments, `sudo`, `doas`, `env`, `nohup`,
`time`, `nice`, `ionice`, `timeout`, `stdbuf`, `xargs`, `exec`,
`command`, `builtin` with their options, and the program's directory or
leading backslash.

| Policy | Matches | Does not match |
|---|---|---|
| exact `reboot` | `reboot`, `ls; reboot`, `sudo -u root reboot`, `/sbin/reboot`, `echo $(reboot)` | `echo reboot`, `rebooted`, `echo 'ls; reboot'` |
| regex `^rm\s+-rf\s+/` | `rm -rf /var`, `cd /; rm -rf /tmp/x`, `nohup rm -rf / &` | `rm -r -f /`, `"rm" -rf /` |
| contains `curl` | any line with `curl` in it, quoted or not | |

For SQL (database gateways): the text, the text without comments, and
each statement split at `;` outside literals, read as PostgreSQL or MySQL
reads them (backslashes, dollar quotes, `#` comments, MySQL's executable
comments `/*! … */` kept).

## 3. Enforcement on SSH

- **`exec`** (`ssh host 'cmd'`, scp, rsync, Ansible): checked before it is
  sent. Refused, it never reaches the target; the client gets
  `command refused by the BastionOS policy "…"` on stderr and exit status
  126.
- **Terminal** (SSH with `-t`, the web terminal): when Enter would accept
  a line at a shell, the gateway waits until the terminal has displayed
  what was typed (at most 500 ms; in practice immediate), reads the line
  as displayed and checks it. Refused, Enter is not sent: the line is
  cleared on the target (Ctrl-C to bash, zsh or fish; Ctrl-U without a
  line editor), the user sees the policy's name, and whatever else was in
  the same write is dropped. A multi-line paste is one line.
- **A shell without a terminal** (`ssh -T host`) shows no lines: when a
  `deny` applies to the connection, it is refused with a message.
- The policies are those of the connection's grant: a change applies to
  connections opened afterwards. A grant whose policies the gateway
  cannot compile is refused (`command_policy_invalid`).

## 3a. Commands held for a review

A `review` policy ([ADR-0076](../adr/0076-command-review.md)) holds the
SSH commands it matches, `exec` and terminal lines, web terminal
included:

- The gateway tells the user the command waits, asks the control plane
  for a review and holds the command (or the Enter of its line) until it
  ends. Approved, the command runs and the user sees who approved it;
  denied, it is refused as by a `deny`, with the reviewer's comment; not
  decided within the policy's `minutes`, refused.
- A reviewer is a member or a member of a group the policy named when the
  command was held, active, and never the user who typed it. One approval
  suffices; a denial needs a comment.
- Fail closed: a policy changed, disabled or deleted since the connection
  opened, a control plane that cannot be reached, or a gateway that cannot
  hold commands refuses the command. The database gateways and ad hoc runs
  cannot hold a command: a `review` policy is SSH only, and they read it as
  `deny`.
- A shell without a terminal is refused when a `review` applies, as for a
  `deny`.
- While a terminal waits, its keyboard waits too; Ctrl-C does not cancel
  the wait.

## 4. Enforcement on databases

The statements the database gateway reads
([DATABASE-GATEWAY](DATABASE-GATEWAY.md)) are checked whole, before they
are sent; a refused statement never reaches the server and the session
goes on.

- **PostgreSQL**: a refused `Query` is replaced by a statement that raises
  `command refused by the BastionOS policy "…"` (SQLSTATE `42501`) and
  runs nothing; a refused `Parse` (prepared or extended query) by one that
  fails to parse with the same text (SQLSTATE `22P02`), so that its Bind
  and Execute fail too. The server answers in its place among the
  others: pipelined messages, transactions (an error aborts the current
  one, as any error does) and the client's state stay consistent.
- **MySQL, MariaDB**: a refused `COM_QUERY`, `COM_STMT_PREPARE` or
  `COM_INIT_DB` is answered by the gateway with error 1227 (SQLSTATE
  `42000`) and the same text. A statement over 16 MB (several packets),
  which the gateway does not hold whole, is refused when a deny applies
  to the connection.
- A grant whose policies the gateway cannot compile refuses the
  connection.

## 5. Records and audit

- Each command a policy matched is recorded with the policy's ID, name,
  version and action ([SSH-COMMANDS](SSH-COMMANDS.md)), shown on the
  connection's commands page (refused, alert, exception). A refused
  command never has an exit status.
- A held command's record names its review (`review_id`,
  `review_status`): it ran only when the review approved it, which the
  control plane reads from the review, not from the gateway. A review
  still pending when the gateway reports the command (it stopped waiting)
  is closed as expired. The history's `denied` decision includes the
  commands a review did not approve.
- Reviews: `bastionos.audit.session.command_review/v1` when asked for
  (the user as actor) and when decided (the reviewer as actor, the
  comment) or expired; outcome `failure` unless approved; category
  `command`.
- Audit: `bastionos.audit.session.command/v1` with `policy_id`,
  `policy_name`, `policy_version`, `policy_action`; outcome `failure` for
  a refused command. The connection's `access.decision` event lists the
  command policies it carried (`id@version`). Changes to policies are
  `admin.change` events (`command_policy`).

## 6. API and console

| Operation | Permission |
|---|---|
| `GET /orgs/{orgId}/command-policies` (`q` searches names; in evaluation order), `GET …/{policyId}` | `policies:read` or `installation:organizations:read` |
| `POST /orgs/{orgId}/command-policies`, `PUT …/{policyId}`, `DELETE …/{policyId}` | `policies:write` or `installation:organizations:write` |
| `POST /orgs/{orgId}/command-simulation` | `policies:read` |
| `GET /orgs/{orgId}/command-reviews` `view=to_review` (default) or `mine`, `GET …/{reviewId}` (its user, its reviewers) | any member |
| `GET /orgs/{orgId}/command-reviews?view=all`, `GET …/{reviewId}` | `sessions:read`, within the supervision scope |
| `POST …/command-reviews/{reviewId}/approve`, `…/deny` (a comment) | a reviewer of the review, not its user |

The simulation takes a command, a protocol (default `ssh`), and
optionally a user and an account (without them, that side of the scope
is not checked) and `include_disabled`. It answers what the gateway would
do and lists every policy that matches, in order.

Console: **Command policies** (Access → Rules → Commands): list with search, editor (reviewers and wait for `review`),
and a "test a command" panel. **Commands to review** (Work → To approve →
Commands): the commands waiting on the caller, refreshed every 5 seconds,
approve or deny with a comment; the caller's own; all with
`sessions:read`.

## 7. Limits

What a pattern cannot see runs. Among others (`cmdpolicy.TestKnownBypasses`):

- a variable or an alias for the program (`x=rm; $x -rf /`), a quoted or
  escaped name (`"rm"`, `r\m`), an encoding piped to a shell, a shell given
  the command as an argument (`sh -c '…'`) unless the pattern is
  unanchored, the same options written differently (`rm -r -f /`), another
  program that does the same thing (`find / -delete`), a script;
- what a program reads from its input (`ssh host sh` then typing, a
  here-document, `ssh host bash < script`): only the `exec` is checked;
- anything typed inside a full-screen program. A line typed while a
  command runs, or before the target answered the previous Enter, is
  checked as the terminal displays it and as it was typed (PT3-SSH-02);
  typed without echo (after `stty -echo`, or at a password prompt), a
  line is checked as it was typed against the rules that deny or hold
  for review, and a refused one is recorded as `(line typed without
  echo)` with its policy, never with its text, which may be a password;
  a review rule refuses it without a review, since its text is not shown
  to a reviewer. A rule that refuses everything (the last rule of an
  allow list) refuses such a line only at the prompt of a line editor
  with bracketed paste (bash 5.1 and later, zsh, fish): at a program's
  prompt, or in a shell without one (dash, older bash), nothing tells a
  command from a password, and the line runs unchecked by that rule. A
  line typed without echo that no rule refuses is not recorded unless
  the shell displays it when it runs it; typed ahead of an Enter the target has not answered
  after 2 seconds, it is cleared and not run. The gateway learns
  that a full-screen program or a bracketed paste line editor runs from
  what the target displays, so a user who can make the target display
  those sequences (`printf '\033[?1049h'`) is taken to be in one. A
  bracketed paste the user's own client opens counts only when the
  target asked for bracketed paste (PT3-SSH-01).
- SQL built or run elsewhere than in the statement: dynamic SQL
  (`EXECUTE format(…)` in PL/pgSQL, MySQL's `PREPARE s FROM @q`), a
  function, procedure, trigger or event that runs it, a quoted or
  differently written identifier (`"orders"`, `` `orders` ``,
  `public.orders`).

Host-side least privilege (sudoers, database grants) and the session
recording remain the reference. Use unanchored patterns or `contains`
for broader coverage, at the price of false positives.

## 8. Tests

| Criterion | Test |
|---|---|
| Validation, order, first match, case, shell and SQL parts, unwrapping, known bypasses, RE2 linear time, bounds | `cmdpolicy` (libs/go/platform) |
| API, permissions, search and pages, simulation with scopes and disabled policies, disabled groups, versions, delete guards, the grant's policies, records and audit | `service.TestCommandPolicies` |
| `exec` refused and alert recorded; shell without a terminal refused; terminal line refused before Enter, typed ahead too; unreadable policies refuse the connection | `proxy.TestCommandPolicies*` |
| Statements refused as query and prepared, the table left intact, the session going on, a policy name with quotes, backslashes and dollars; over 16 MB; alerts recorded; unreadable policies | `pg.TestGatewayAgainstPostgreSQL`, `mysql.TestGatewayAgainstMySQL` (real PostgreSQL, MySQL 8.4, MariaDB 11.4) |
| Against a real OpenSSH server and shell, and a real PostgreSQL | `e2e.TestSSHThroughTheGateway`, `e2e.TestPostgreSQLThroughTheGateway` (`scripts/ssh-e2e.sh`) |
| Console: list, search, editor, pattern errors, simulation; policy shown on commands | `CommandPolicies.test.tsx`, `Commands.test.tsx` |
| Review policies validated (SSH only, reviewers, wait); the gateway's request and wait; who sees and decides (never the user); approved, denied, abandoned reviews and the records they decide; audit and chain | `service.TestCommandReviews` |
| A held `exec` runs once approved, refused when denied, expired or unavailable; a held terminal line sent only once approved, cleared when denied | `proxy.TestCommandReview*` |
| Console: reviews to decide, approve, deny with a comment, views; review policy editor | `CommandReviews.test.tsx` |
