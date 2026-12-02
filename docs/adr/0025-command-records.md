# ADR-0025: Command records from the gateway's view of the session

- Status: Accepted (2026-11-18)
- Date: 2026-11-18

## Context

EP-SSH-06 lists the commands run during an SSH connection, "where
technically observable" ([SSH-AUDIT-AND-SESSION-CONTROL](../features/SSH-AUDIT-AND-SESSION-CONTROL.md)).
The gateway relays bytes; it does not run the shell. Two kinds of input
reach it:

- the command of an `exec` request (`ssh host 'cmd'`), exact;
- keystrokes on a terminal, which include passwords typed without echo
  (`sudo`, database clients). ADR-0023 already refuses to record them.

Command policies (EP-CMD-01) come later and will need the same view of a
command line.

## Decision

- **What is a command.**
  - `exec`: the command of the channel, reported before it is sent to the
    target. Its exit status is reported when the target sends it.
  - `terminal`: on a channel with a terminal (`pty-req`), each line the
    user entered, **as the terminal displayed it**, without the prompt.
    The gateway follows the displayed line with a small terminal model
    (wrapping rows, cursor moves, erase, insert, delete, alternate
    screen). Keystrokes only say when the user typed and when they
    pressed Enter. What was not echoed never enters a record.
- **When a line ends.**
  - Line editors that support bracketed paste (bash 5.1 and later, zsh,
    fish) switch it on while they read a line and off when the user
    accepts it. On a channel that shows this, a command is the line
    accepted with Enter, read when the editor switches bracketed paste
    off. A multi-line paste is one command, and what other programs read
    (`cat`, a password prompt) is not a command.
  - Otherwise (older shells, `dash`, `ash`): the line displayed at the
    first line feed after Enter. Enter that gets an answer without a line
    feed (input not echoed) drops the line. A line typed before the
    previous one was displayed is not followed.
  - Nothing is followed on the alternate screen (`vi`, `less`, `top`).
- **Secrets.** Common secrets on a command line are replaced by `***`
  and the record is marked `redacted`: `NAME=value` where the name says
  pass, secret, token, key or credential; `--password`, `--token` and
  similar options; `mysql -p…`; `sshpass -p`; `curl -u user:…`;
  `scheme://user:…@`; `Authorization:` headers. The patterns are RE2
  (linear time). This is a courtesy to readers of the records, not a
  guarantee: the encrypted recording keeps what the terminal displayed.
- **Fail closed, like file transfers.** A command is reported before the
  user sees its result (3 attempts, 200 ms then 800 ms apart). An `exec`
  that cannot be reported is refused; a terminal line that cannot be
  reported ends the channel before its output is shown. The exit status
  is reported best effort: the command has already run.
- **Storage.** One row per command in `commands`, with an ID the gateway
  chooses (a retried report is stored once) and an audit event
  `bastionos.audit.session.command/v1`. The application may only fill
  `exit_status` and `ended_at`, once, on an `exec` row of the same
  connection and channel (column grants and the upsert's conditions).
  Commands are at most 4,096 bytes; longer ones are cut and marked
  `truncated`.
- **Availability.** Community core, always on, like recordings and file
  transfers.

## Alternatives considered

- **Reconstructing commands from keystrokes.** Exact for simple typing,
  but it captures passwords typed without echo, and it misses what the
  line editor did (completion, history, search). Rejected for the same
  reason as keystroke recording in ADR-0023.
- **Shell integration on the target (OSC 133 prompt marks, a `PROMPT_COMMAND`
  hook, auditd).** More precise, with exit statuses of terminal commands,
  but it needs changes on every target and trusts the target's shell
  configuration. Possible later as an option; host-side auditing remains
  the reference for enforcement.
- **Parsing the recording after the session.** No fail-closed record
  while the session runs, and command policies need the line before it
  runs.

## Consequences

- Records are observations, not a control. Shells, aliases, scripts and
  full-screen programs run things the gateway does not see as commands,
  and a line editor with an unusual display (a right prompt, for example)
  can leave extra text in a record. The recording is the reference.
- Exit statuses exist for `exec` commands only.
- Command policies (EP-CMD-01) can reuse the same line model: the
  displayed line is known when the user presses Enter, before the gateway
  passes Enter on.
- Gateways need a control plane that knows `POST .../commands`: the
  upgrade order of [DEPLOYMENT-AND-HA](../deployment/DEPLOYMENT-AND-HA.md)
  (control plane first) applies.
