# ADR-0041: Suggestions while typing in the web terminal

- Status: Accepted (asked for by the product owner, 2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0026](0026-web-terminal.md) (web terminal),
  [ADR-0015](0015-frontend-stack.md) (user preferences)

## Context

The remote shell already completes with Tab (`mkd` Tab gives `mkdir`). The
product owner wants more: while typing `mk`, the likely rest (`dir`) shows
at once, and Tab takes it, as fish or zsh-autosuggestions do. The web
terminal is a bastion's terminal: whatever helps typing must not change
what is run, what is audited, nor keep secrets where they were not.

## Decision

- **In the browser, drawn only.** The suggestion is drawn dimmed after the
  cursor (theme colour `dim`, all 11 terminal themes, both skins). Nothing
  is sent until it is accepted; accepted, its characters are sent as typed
  keys. The gateway, the command policies, the recording and the audit see
  exactly what they would see if the user had typed them: they stay the
  only truth about what runs.
- **Keys.** Tab, → or End accept the whole suggestion; Escape hides it
  until the next line. Without a suggestion, Tab goes to the shell as
  before, so its own completion is unchanged. A command name already
  whole (`ls`, `vi`) suggests nothing from the list of commands.
- **Where the line is read.** From the screen: the text between the first
  shell prompt end on the logical line (`$ `, `# `, `% `, `❯ `, not psql's
  `=# `) and the cursor, with nothing after the cursor. Nothing is
  suggested on the alternate screen (vim, less, top), when the cursor is
  hidden, when the view is scrolled back, nor on a line without a prompt
  (a password prompt). Keys not yet echoed by the gateway are counted
  ahead of the screen, so a fast Tab never types a stale suggestion.
- **Sources.** The lines run in this browser tab, most recent first, then
  a list of about 170 common Linux commands for the word in command place
  (start of line, after `sudo`, `|`, `&&`, `;`…).
- **The history is kept in memory only**, for the life of the tab: never in
  browser storage, never sent to the server. A line is kept once the shell
  took Enter, as the screen shows it: what was typed without echo (a
  password) is not on the screen and never kept. Lines that may hold a
  secret (`PASSWORD=`, `--password`, `-psecret`, `user:pass@`, `token=`,
  `Authorization`, `sshpass`…) and lines starting with a space (the
  shells' `ignorespace`) are not kept. At most 300 lines.
- **A user preference**, `terminal_suggestions`, on by default, saved by
  the control plane like the terminal theme (migration 0036): Settings →
  Display, and a box under the terminal theme in the Terminal space.

## Consequences

- Tab has two meanings: accept a visible suggestion, otherwise the shell's
  completion. Escape gives Tab back to the shell for the current line.
- A new tab starts with the common commands only. A history that follows
  the user from one browser to another would come from the command lines
  the gateway already reports (audit), filtered by the same rules, behind
  the same permissions: possible later, not done here.
- The prompt detection is a heuristic. A prompt without one of the ends
  above gets no suggestions; it never gets wrong keys sent, since nothing
  is sent without Tab, → or End on a visible suggestion.
