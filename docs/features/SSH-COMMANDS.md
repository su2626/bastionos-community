# SSH command records (EP-SSH-06)

Status: **implemented** for the SSH gateway: the command of each channel
and each line entered at a terminal are reported before the user sees
their result, stored, audited, and listed per connection. Decision:
[ADR-0025](../adr/0025-command-records.md).

**Availability:** Community. Command records are part of the core; no
license is needed.

## 1. What is recorded

| Source | What | When it is reported | Exit status |
|---|---|---|---|
| `exec` | The command of a channel (`ssh host 'cmd'`, `ssh -t host top`), exactly as sent | Before the gateway sends it to the target | When the target sends it |
| `terminal` | Each line the user entered on a channel with a terminal, as the terminal displayed it, without the prompt | Before the output that follows it reaches the user | None |

- A line comes from the **display**, not from the keystrokes: what the
  terminal did not echo (a password at a `sudo` or database prompt) is
  never recorded. Command policies still check such a line as typed; a
  refused one is recorded as `(line typed without echo)`
  ([COMMAND-POLICIES.md](COMMAND-POLICIES.md)). Completion, history and search are recorded as the
  line editor displayed the result.
- With a line editor that supports bracketed paste (bash 5.1 and later,
  zsh, fish), a command is a line the editor accepted with Enter; a
  multi-line paste is one command with its line breaks, and lines read
  by other programs (`cat`, `read`) are not commands. Without one (older
  bash, `dash`, busybox `ash`), a command is the line displayed when Enter
  is followed by a line feed.
- Nothing is recorded while a full-screen program uses the alternate
  screen (`vi`, `less`, `top`).
- In a shared session ([SESSION-SHARING](SESSION-SHARING.md)), a line an
  invitee with control typed in carries `typed_by`: the user IDs of the
  invitees whose keys reached it (the user's own keys are not listed).
  The control plane accepts only invitees of that connection.
- A line entered while its web terminal was in a broadcast
  ([ADR-0148](../adr/0148-broadcast-input.md)) carries `broadcast`: the
  broadcast's ID, the same on every terminal it reached (migration 0102,
  also in the audit event). Only terminal lines carry one.
- SFTP channels have no commands; their file operations are in
  [SSH-FILE-TRANSFERS](SSH-FILE-TRANSFERS.md). A shell without a terminal
  (`ssh host < script`) records nothing but its `exec` command, if any.

## 2. Secrets

Common secrets are replaced by `***` and the record is marked
`redacted`:

| Pattern | Example | Stored |
|---|---|---|
| `NAME=value`, the name containing pass, pwd, secret, token, api key, private key or credential | `export DB_PASSWORD=hunter2` | `export DB_PASSWORD=***` |
| `--password`, `--passwd`, `--pass`, `--secret`, `--token`, `--api-key`, `--access-key`, `--secret-key` (with `=` or a space) | `app --token abc` | `app --token ***` |
| `-p` attached to `mysql`, `mariadb`, `mysqldump`, `mysqladmin` | `mysql -u root -phunter2` | `mysql -u root -p***` |
| `sshpass -p` | `sshpass -p hunter2 ssh h` | `sshpass -p *** ssh h` |
| `curl` with `-u` or `--user`: the whole user and password argument | `curl` `-u` `bob:hunter2` | `curl` `-u` `***` |
| `scheme://user:…@` | `git clone https://bob:pw@git/r` | `git clone https://bob:***@git/r` |
| `Authorization: Bearer`, `Basic`, `Token` | `-H "Authorization: Bearer abc"` | `-H "Authorization: Bearer ***"` |

A value is a whole shell argument: quoted parts and escapes included
(`mysql -p'two words'` becomes `mysql -p***`); an unclosed quote runs to
the end of the line. This is best effort. A secret in another form is
stored as typed. The
session recording ([SSH-RECORDINGS](SSH-RECORDINGS.md)), encrypted and
replayed only by auditors, keeps what the terminal displayed.

## 3. Fail closed and storage

- A command is reported to the control plane before it reaches the target
  (3 attempts, 200 ms then 800 ms apart). An `exec` that cannot be
  reported is refused and never reaches the target. A terminal line is
  reported when Enter accepts it, before Enter is passed on, with or
  without command policies
  ([ADR-0097](../adr/0097-recorded-before-the-target.md)); one that cannot
  be reported is not run: Enter is not passed on and the channel ends.
  When the line ends, the display is read again, and a line other than
  the one reported (a program that redrew it) is reported too.
  The exit status is reported best effort (the command has run).
- Each command is a row of `commands` ([DATABASE-SCHEMA](DATABASE-SCHEMA.md))
  with an ID the gateway chooses, so a retried report is stored once, and
  an audit event `bastionos.audit.session.command/v1`
  ([API-AND-EVENTS](../architecture/API-AND-EVENTS.md)). The exit status is
  set once, on an `exec` row of the same connection and channel, without
  an event of its own. A gateway can report only for the connections it
  holds.
- Commands longer than 4,096 bytes are cut and marked `truncated`.

## 4. Reading the commands

- API: `GET /orgs/{orgId}/connections/{connectionId}/commands`, in the
  order they were reported, 100 per page (up to 500). Needs
  `sessions:read` (`org_admin`, `org_auditor`) or
  `installation:organizations:read`.
- Console: **commands** next to a connection on the connections page
  ([WEB-CONSOLE](WEB-CONSOLE.md) §7).
- History of the organization (EP-AUD-02): `GET /orgs/{orgId}/commands`,
  with the same permission, lists the commands of every connection by
  start time, newest first (`order=asc` reverses), each with its user,
  asset, account and protocol, and the invitees who typed the line
  (`typed_by`, with their usernames). Filters, all applied by the server:
  `q` (part of the command), `user` (username or display name of the
  connection's user or of an invitee), `asset` (name or address),
  `account`, `protocol`, `decision` (`accepted`, `denied`, `alert`),
  `broadcast` (one broadcast's ID: what it ran on each target), `from`
  and `until`. Text filters are substrings, ignoring case. Pages
  hold 50 rows (up to 500); `total` counts the matches up to 10,000
  (`total_exact: false` beyond). The index `commands_history`
  (migration 0041) gives the order; text filters are checked row by row
  along it, so a narrow period keeps a rare search fast.
- Export: `GET /orgs/{orgId}/commands/export`, same permission and
  filters, as CSV (UTF-8 with a byte order mark, at most 50,000 rows;
  `Bastionos-Export-Truncated: true` when there were more). Each export
  is audited, in a transaction of its own committed before a row is sent
  (`bastionos.audit.session.commands.exported/v1`: who, the filters, the
  row count). A cell a spreadsheet would run as a formula is written
  after an apostrophe: commands are typed by the people the export is
  about.
- A member without `sessions:read` gets `403` on both: nobody reads the
  commands of others without the permission of the connection history.
- Console: **Commands** in the Audit space
  ([WEB-CONSOLE](WEB-CONSOLE.md) §11).

Acceptance (history): filters combine and are case-insensitive; pages
keep the order both ways and never repeat a row; a member without the
permission and another organization's administrator read nothing; an
export holds the same rows as the search and leaves an audit event.

## 5. Limits

- These are observations, not a control. Aliases, functions, scripts,
  `eval`, programs that read their own input, and anything run from a
  full-screen program are not seen as commands. Host-side least privilege
  and auditing remain the reference for what ran.
- A line editor with an unusual display (a right-hand prompt, a prompt
  redrawn differently) can leave extra text in a record; wide characters
  (CJK) can shift a wrapped line. The recording shows what was displayed.
- Without a bracketed-paste line editor, a line typed before the previous
  one was displayed is not recorded, and a program that answers Enter on
  the same line can have its answer recorded.
- Command policies (exact, contains, regex; deny, alert, allow) are
  checked on the same view: [COMMAND-POLICIES](COMMAND-POLICIES.md). A
  command a policy matched carries the policy (`policy`: ID, name,
  version, action); a refused one never ran.

## 6. Tests

| Criterion | Test |
|---|---|
| Lines followed from the display of real bash 5.2 sessions: wrapping, history, editing, paste, Ctrl-C, other programs, alternate screen, colors, UTF-8 | `proxy.TestLineScreenWithALineEditor` |
| bash without bracketed paste and dash; an unechoed answer drops the line | `proxy.TestLineScreenWithoutALineEditor` |
| A password typed without echo is never recorded | `proxy.TestLineScreenNeverShowsWhatWasNotDisplayed` |
| A line typed without echo is checked against the policies and refused without recording its text; a password at a prompt passes and is recorded nowhere; allow lists | `proxy.TestCommandPoliciesLineTypedWithoutEcho`, `proxy.TestCommandPoliciesBashWithoutEcho`, `proxy.TestCommandPoliciesPasswordWithoutEcho`, `proxy.TestCommandPoliciesAllowListWithoutEcho` |
| Bounded memory whatever the target displays (cursor moves, line feeds, insertions) and no panic on any input | `proxy.TestLineScreenBounds`, `proxy.TestLineScreenMemoryIsBounded`, `proxy.FuzzLineScreen` |
| `exec` reported before it runs, then its exit status; terminal lines reported with secrets redacted; no terminal, no lines | `proxy.TestCommandsAreReported` |
| A report that fails refuses the `exec` and ends the shell before the output | `proxy.TestCommandReportFailureEndsTheChannel` |
| Redaction patterns | `proxy.TestRedactCommand` |
| Stored once per ID, exit status set once and only on `exec`, only by the connection's gateway, listed by page, permissions, audit event; a broadcast's ID on terminal lines only, listed, filtered and audited | `service.TestCommands` |
| Against OpenSSH: an `exec` with its exit status and a line typed at a terminal, listed by the API | `e2e.TestSSHThroughTheGateway` |
| Console: link for `sessions:read`, list with sources, exit statuses, redacted and truncated marks, pages, empty state | `Commands.test.tsx` |
