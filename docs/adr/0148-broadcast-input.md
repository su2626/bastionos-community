# ADR-0148: Broadcast input to several web terminals

- Status: Accepted (requested by the product owner, 2026-12-18)
- Date: 2026-12-18
- Builds on: [ADR-0026](0026-web-terminal.md) (web terminal),
  [ADR-0025](0025-command-records.md) (command records),
  [ADR-0034](0034-command-policies.md) (command policies),
  [ADR-0037](0037-session-sharing.md) (typed by)

## Context

Operators often run the same commands on a handful of servers: a package
update, a restart, a check. Other bastions let them type once in a web
terminal and send the keys to several open terminals at a time. The
product owner asked (2026-12-18) for the same in the terminal space, in
Community, limited to four terminals, the most the panes show at once.

A bastion must not let this become a way around its controls: a command
refused, held for review, or recorded on one target must be on every
target it reaches.

## Decision

1. **In the console only.** A broadcast is a group of open SSH or Telnet
   web terminals of the same user: one source and up to three targets. The
   console sends what is typed in the source (keys, text, a paste, an
   accepted suggestion) to each target's own socket, as if typed there.
   Keys are encoded for each target (cursor keys mode, bracketed paste), so
   that an arrow in `vim` on one target and in a shell on another both
   arrive right. What is typed in a target stays there. No new channel
   reaches the gateway, and nothing is fanned out server-side.
2. **Same checks everywhere.** Each terminal keeps its own connection,
   grant, command policies, reviews, recording and command records: the
   gateway sees ordinary keys and decides on each connection alone. A
   command a policy refuses on one target is refused there and runs on
   the others. A target whose session ended, or was refused, is skipped.
3. **The group, for the audit.** The console draws a UUID per broadcast
   and sends `{"type":"broadcast","group":…}` to each member's gateway
   (`""` when it leaves). The gateway marks the lines reported meanwhile
   (`broadcast` on the command), the control plane stores it (migration
   0102, `commands.broadcast`, indexed) and audits it in the command's
   event. The command history shows "broadcast" on those lines, filters on
   one group (`?broadcast=`, also in the CSV export) and so lists what one
   broadcast ran, target by target. The mark is information: a console
   that does not send it changes nothing to the checks of point 2.
4. **The console.** Right-click (or the menu key) on a tab: duplicate the
   connection, reconnect, broadcast from this tab, choose targets, stop,
   stop receiving, close. A window chooses at most three targets among the
   open SSH and Telnet terminals; starting shows source and targets side
   by side or in the grid, the source with the keys. The source tab and
   pane carry a waves mark and a "→ n" chip that stops it, the targets a
   "receives" chip; the status line names the broadcast. A button beside
   the layouts starts one from the terminal in front, or stops it. Closing
   the source ends the broadcast; closing the last target too.

## Consequences

- Community feature, every edition; no license check.
- Native SSH clients are not concerned: the console is what types in
  several terminals.
- A broadcast lasts as long as the page: it is not kept across reloads.

## Alternatives considered

- Fanning out in the gateway: one more path for keys, with its own checks
  to keep in step; the per-connection path already does everything.
- Allowing any number of targets: the product owner asked for four
  terminals at most, all visible.
