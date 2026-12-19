# Web terminal (EP-SSH-02)

Status: **implemented**: a shell on an account from the web console,
through the SSH gateway, recorded and with its command lines reported like
an SSH connection. Decision: [ADR-0026](../adr/0026-web-terminal.md).
Builds on [SSH-GATEWAY](SSH-GATEWAY.md), [SSH-RECORDINGS](SSH-RECORDINGS.md)
and [SSH-COMMANDS](SSH-COMMANDS.md).

## 1. Using it

The **terminal space** (`/terminal`: rail item `TRM`, portal link
"terminal", keys `g t`) is laid out as a workspace:

- **Top**: one tab per session, `account@asset`, with its state, the
  icon of the asset's kind and its mode (SFTP, Telnet, RDP, VNC, SQL); `+`
  shows the empty page (quick connect by `account@asset`); ◧ and ◨ hide or
  show the side panes.
- **Left**: *recent connections* (the last 8 asset, mode and account
  opened; one click reopens one), the **tree** of what the user may open,
  whatever the protocol (servers, desktops, databases, clusters, each
  with the icon of its kind, none set apart by protocol), filed in their
  nodes, and *favourites*. Each node shows how many assets
  it holds and folds on a click; a filter (name or address) opens every
  node holding a match; the tree also moves with the arrow keys (← folds
  or goes up, → unfolds). ☆ on an asset row adds it to the favourites.
- **Middle**: the active terminal, or the empty page; or up to four
  sessions at once, see *Panes* below.
- **Right**: the active session (asset, address, account, protocol,
  state, duration, session ID, whether it is recorded; target monitoring
  and sharing are marked as coming, §6), or, with no session, the
  selected asset's card: address, kind, protocols and ports, accounts,
  and one direct button per way it opens (**terminal SSH**, **SFTP
  files**, **Telnet**, **RDP desktop**, **VNC desktop**, **SQL
  workbench**, each with the first account that allows it), then
  **other account…**.
- **Bottom**: a status line: who is signed in, the active target and
  protocol, the number of tabs and of connected sessions.

A double click, Enter or a right click on an asset opens the connection
window: the mode (**SSH**, a shell, **SFTP**, files, **Telnet**, **RDP**
or **VNC**, a remote desktop, the **SQL workbench**, or, for Redis,
MongoDB and Kubernetes, the **desktop client**), the account
(only those whose actions allow the mode), and the method: **built-in** (a web terminal in a tab) or
**application** (the command for an SSH client, `ssh -p 2222
'user#account@asset#org'@host`, with a copy button). The login always names
the organization, so it is never ambiguous, and is quoted for a POSIX
shell, since account and asset names may hold any printable character.
The host and port are the installation's (`BASTION_SSH_PUBLIC_HOST`,
empty for the console's own host name, and `BASTION_SSH_PUBLIC_PORT`,
default 22, `-p` left out; Compose sets the published `BASTION_SSH_PORT`,
Helm `sshGateway.service.publicHost` and `publicPort`, defaulting to
`sshPort`), returned with the targets in `ssh_gateway`. **Connect automatically**
remembers the mode and account for that asset: the next double click
opens it directly while the policies still allow it; a right click always
opens the window. Enter opens, Escape closes. Recent connections,
favourites and automatic choices are per browser and per organization
(local storage); losing them loses no access.

Opening an asset, mode and account already open opens another session on
it (two shells on the same server side by side): each is a session of its
own, with its own ticket, recording, command policies and audit, and its
tab is numbered (`deploy@web-01 (2)`). An open session comes back from its
tab, from the asset card ("open on this asset", one click each) or from
the new session page and free panes ("open sessions not shown"). **+**
(new session) frees the active pane for a new session; the tabs and their
sessions stay. × or **disconnect** closes the tab and its session.

**Panes** (`web/src/lib/split.ts`). The four buttons at the right of the
tabs, or **Ctrl+Shift+1…4** (by physical key, so on AZERTY too), cut the
middle into one pane, two side by side, two one above the other, or a
grid of four. The tabs stay the list of open sessions; each pane shows one
tab, and every tab keeps its own connection, recording, command policies,
suggestions and sharing whether it is shown or not. The pane with the keys
is marked on top; its tab is the active one, described in the right pane
and the status line. A click in a pane, or **Ctrl+Shift+arrows**, gives it
the keys; **Ctrl+Shift+Enter** zooms it to the whole middle and back.
These keys are taken before the terminal only when they have a use (the
arrows and Enter with two panes or more); Ctrl+Shift+C and V stay copy and
paste, and AltGr combinations are left to the shell. Growing a layout
fills the new panes with tabs not shown; shrinking keeps the pane with the
keys. A new session opens in the pane with the keys if it is free, else in
the first free pane, else in the pane with the keys. A tab dragged onto a
pane is shown there (two panes swap); **remove** takes a session out of
its pane without closing it; a free pane lists the sessions not shown.
Closing a tab shows the next one not shown in its pane. A pane resized
resizes its terminal (the PTY follows); a terminal hidden keeps its size,
and only the session in front takes the keys when it connects.
The line between two panes can be dragged to share the space differently
(no pane under 15 % of it); a double click shares it equally again, and
with the keys the arrows move it and Home brings it back to the middle.
The layout and the divider positions are remembered per user and
organization in the browser (like recent connections and favourites) and
come back on the next visit; sessions never do, and with no session open
the space shows the new session page whatever the layout.

**Broadcast** ([ADR-0148](../adr/0148-broadcast-input.md)). The menu of a
tab (right-click, or the menu key) offers to broadcast from it: a window
chooses up to three other open SSH or Telnet terminals, and what is then
typed in the source goes to each target too, as if typed there, encoded
for each (cursor keys, bracketed paste). Source and targets are shown side
by side or in the grid; the source has a waves mark and a "→ n" chip that
stops the broadcast, each target a "receives" chip that leaves it. What is
typed in a target stays there. Each terminal keeps its own connection, so
its command policies, reviews, recording and command records apply as to
any key; the gateway is told the broadcast's ID and marks the lines
reported meanwhile. The same menu duplicates the connection, reconnects
and closes the tab.

**Files** (mode SFTP, needs `download` or `upload`): the tab is a file
browser. It opens in the account's home directory and lists the folder,
folders first; a click on a folder (or `../`, ↑) moves (the rows' actions,
uploads and new folders apply to the folder listed, until another one is
read), the path field
takes an absolute path, ⟳ reads the folder again. With `download`, each
file has **download**; with `upload`, **upload files** (several at once),
**new folder**, **rename** and **delete** (a second click confirms). A
line under the list says what the actions allow, and the last eight
transfers show their progress. A refusal of the access policies or of the
target is shown above the list. Every operation goes through the gateway's
SFTP relay and is checked and audited as for an SFTP client
([SSH-FILE-TRANSFERS](SSH-FILE-TRANSFERS.md)); a file browser leaves no
screen recording. The application method shows the `sftp -P <port> …`
command. The session pane shows the protocol, and the asset card a direct
**SFTP files** button with the first account that allows files.

A desktop (ADR-0067) and the SQL workbench (ADR-0073) open in a tab as a
shell does, each with its own bar (Ctrl+Alt+Del, clipboard and full
screen; database, editor or graphical mode) ending with **disconnect**;
they take a pane like any tab. Their **application** method gives the
single-use `.rdp` file (ADR-0109) or a connection token for the client of
the computer, shown in the window. `/desktops/open` and `/sql` still open
one in a browser tab of its own, for links kept from before; **Mes
accès**, **Databases** and **Desktops** now open the terminal space,
`/terminal?asset=…&account=…&mode=rdp|vnc|sql` (by ID or by name;
`view=gui` for the workbench's graphical mode).

The tree comes from `GET /orgs/{orgId}/my-access` (every protocol, read
500 assets at a time, cut past 20,000), as **Mes accès** does; for SSH,
`GET /orgs/{orgId}/my-targets` gives the same answer: any member of the
organization gets the active SSH accounts that the access policies grant
now, from the caller's address, with the actions granted (`connect` for a
shell, `download`/`upload` for files), and only the nodes that hold them.
It is computed with the evaluator the gateway uses (`access.Store.Targets`,
the same answer as `Decide`, account by account); the gateway still
decides, and audits, at each connection. Over 2,000 accounts the list is
cut and says so.

On the portal, the **connect ▸** field still takes `account@asset` (the
asset follows the last `@`); Enter opens `/connect/<account@asset>` in the
current organization. The page shows the state (connecting, connected,
ended with the exit status, ended by an administrator, authorization
expired, refused with the reason) and **reconnect** once it has ended.

The terminal follows the size of the page and the user's terminal theme.
The right pane of an open session has a "thème du terminal" list above
"partage": a choice there is the same preference as in the settings, saved
for the user (`PATCH /me/preferences`) and applied at once to every tab.
Keys are sent as xterm sends them; Ctrl+C copies when text is selected,
Ctrl+V or the browser's paste pastes (as a bracketed paste when the
program asks for it), the mouse wheel scrolls back 1,000 lines.

## 2. Ticket

| Operation | Result |
|---|---|
| `POST /api/v1/orgs/{orgId}/terminal-tickets {account, asset, mode?}` | `201 {ticket, account_id, asset_name, account_username, mode, expires_at}`, `Cache-Control: no-store`; `mode` is `ssh` (default, a shell, needs `connect`) or `sftp` (files, needs `download` or `upload`); `403 ACCESS_DENIED` (checked now, not audited), `400` for another mode, `404` for an unknown account or organization, `401` without a complete session |
| `POST /internal/v1/gateway/terminal {ticket, enforces_actions, modes, exec}` (gateway, mTLS) | `200` grant, as `/connections`, with the ticket's `mode`; `401 UNAUTHENTICATED` for an unknown, used or expired ticket, or a console session that ended, lacks its second factor or belongs to another user; `403 ACCESS_DENIED` and the other refusals of `/connections`, audited; `409 GATEWAY_OUTDATED` for an `sftp` ticket redeemed by a gateway that does not say `modes` (it would open a shell), or an `exec` ticket of an ad hoc run ([ADHOC-COMMANDS](ADHOC-COMMANDS.md)) by one that does not say `exec`; an `exec` grant carries the run's `command`; a `rotate` ticket ([PASSWORD-ROTATION](PASSWORD-ROTATION.md)) is refused to a gateway that does not say `rotations` (the rotation fails), and its grant carries `rotation` (its ID and the new password, wrapped) |

The ticket is the organization ID and 32 random bytes; only the hash of
the random part is stored (`terminal_tickets`, [DATABASE-SCHEMA](DATABASE-SCHEMA.md)).
It is valid 30 seconds and used once. The mode is stored with the ticket
(migration 0024): the gateway opens what the redeemed ticket says, never
what the browser asks.

## 3. WebSocket

`GET /terminal/ws` on the console's origin, forwarded to the gateway
(`BASTION_SSH_WEB_ADDR`, `:8090` in Compose and Helm).

1. The browser sends `{"type":"start","ticket":"…","cols":…,"rows":…}`
   as its first text message, within 10 seconds.
2. The gateway redeems the ticket, connects to the target, starts the
   connection, begins the recording and opens a terminal
   (`xterm-256color`, the size given, default 80×24) and a shell. It then
   sends `{"type":"ready","asset","account","connection","recorded"}`:
   the connection ID and whether the session is recorded, shown in the
   session pane.
3. Binary messages: what the user types, and what the terminal displays.
   Text messages from the browser: `{"type":"resize","cols","rows"}`, and
   `{"type":"broadcast","group"}` when the terminal joins a broadcast (a
   UUID) or leaves it (`""`): the lines reported meanwhile carry it
   (ADR-0148). Any other group is ignored.
4. The end: `{"type":"exit","status"?,"reason"}` (`target_closed`,
   `client_disconnected`, `expired`, `terminated`, `gateway_shutdown`),
   then the socket closes. A refusal is `{"type":"error","code","message"}`
   (`BAD_REQUEST`, `UNAUTHENTICATED`, `ACCESS_DENIED`, `TARGET_NOT_FOUND`,
   `NO_SECRET`, `TARGET_UNAVAILABLE`, `HOST_KEY_MISMATCH`,
   `RECORDING_UNAVAILABLE`, `UNAVAILABLE`).

A WebSocket whose `Origin` names another host than the request is refused
during the handshake (`BASTION_SSH_WEB_ORIGINS` adds accepted hosts). The
gateway pings every 30 seconds; a browser that reads nothing for 30
seconds is disconnected.

A shell ticket on a decision without `connect` opens nothing: the
connection ends as failed with `shell_not_allowed`; a files ticket on a
decision without `download` and `upload`, with `files_not_allowed`.

### Files (mode `sftp`)

After the redemption, the gateway opens the target's `sftp` subsystem and
speaks SFTP to it through the same relay as an SFTP client's: every
request is checked against the actions, refused locally with
`PERMISSION_DENIED` when they do not allow it, and reported before its
answer; a report that fails ends the session. `ready` carries
`"mode":"sftp"`, `home` (the account's home directory) and `actions`.
The browser then sends one request at a time, as text messages with an
`id`:

| Request | Answer |
|---|---|
| `{"type":"list","path"}` | `result` with `entries` (`name`, `dir`, `link`, `size`, `mode`, `mtime`), by name, 10,000 at most (`truncated`) |
| `{"type":"mkdir"\|"remove"\|"rmdir","path"}`, `{"type":"rename","path","to"}` | `result` |
| `{"type":"get","path"}` | `{"type":"file","size"}`, the content in binary messages of 64 KiB, then `result` |
| `{"type":"put","path","size"}` | `{"type":"accept"}` once the target opened the file (else `result` and nothing is sent), then the browser sends `size` bytes in binary messages (256 KiB, waiting while more than 4 MiB are buffered), then `result`; 16 GiB at most |

`result` is `{"type":"result","id","ok","error"?}` with `error` `denied`
(the access policies, or the target), `not_found` or `failed`. Paths are
absolute, at most 4,096 bytes. A download is held in the browser's memory
until it is saved. An upload that the session ends in the middle of is
reported `interrupted`.

## 4. Deployment

- **Compose**: the gateway listens on `:8090` inside the network (not
  published); the `web` service forwards `/terminal/ws` (only that path; `/terminal` is a console page) to
  `BASTION_SSH_GATEWAY_WEB_URL` (`http://ssh-gateway:8090`) with the
  upgrade headers and the `Host` header with its port.
- **Helm**: with `sshGateway.hostKeySecret.name`, the gateway serves
  `:8090` (`terminal` port), the Service `<release>-ssh-gateway-terminal`
  exposes it inside the cluster, the ingress routes `/terminal` to it,
  and the NetworkPolicy lets the ingress controller and the web pods
  reach it. The ingress controller must allow WebSocket upgrades and keep
  the `Host` header (ingress-nginx does both).
- **Development**: `npm run dev` forwards `/terminal` to
  `BASTION_SSH_GATEWAY_WEB_URL` (default `http://localhost:8090`).

## 5. Tests

| Criterion | Test |
|---|---|
| Ticket issued for an allowed account, refused (403, nothing audited) or unknown (404); redeemed once for a grant; used, forged, tampered and expired tickets refused; refused after the console session ends; a deny between issue and redemption is refused and audited once; only the hash stored | `service.TestTerminalTickets` |
| Terminal opened with the ticket, `ready` with the connection ID and recording flag, typed lines echoed, resize, command lines reported, recording with the start size and the resize; a ticket used twice is refused | `proxy.TestWebTerminal` |
| Lines typed during a broadcast carry its group, before and after none; a bad group is ignored; a broadcast line is still refused by a policy | `proxy.TestWebTerminalBroadcast`, `proxy.TestBroadcastMarksLines`, `proxy.TestBroadcastRefusesBadGroups`, `proxy.TestBroadcastKeepsPolicies` |
| Console: menu of a tab, at most three targets, all shown, the group told to each gateway, keys typed in each target and encoded for it, a target that leaves, the source closed | `Terminal.test.tsx`, `broadcast.test.ts` |
| Foreign origin refused at the handshake; a first message that is not `start`; an unknown ticket; a decision for files only opens no shell and ends as `shell_not_allowed` | `proxy.TestWebTerminalRefusals` |
| An administrator's termination and an expired grant end the terminal with an `exit` message | `proxy.TestWebTerminalEnds` |
| The shell's exit status always reaches the browser (20 runs) | `proxy.TestWebTerminalExitStatus` |
| A target that never opens the shell is ended by a termination or by the browser leaving | `proxy.TestWebTerminalStuckTarget` |
| Web terminals need the SSH listener; invalid origin patterns refused | `service.TestWebTerminalConfiguration` |
| Key encoding (cursor modes, modifiers, function keys, control characters), paste framing that a pasted text cannot end, target parsing, control messages | `web/src/lib/terminal.test.ts` |
| The allowed accounts are exactly those `Decide` allows (users, groups, a node and its children, denies taking a shell away, source networks, disabled assets, assets without SSH), with their actions; only the nodes above them; nothing for a stranger or a disabled user | `access.TestTargetsMatchDecide` |
| Any member gets the list, whatever the roles; another organization's administrator gets 404 | `service.TestMyTargets` |
| Tree in nodes with counts, folding, filter; double click, mode and account, built-in or application method with the client login; one tab per asset, mode and account, reopening brings it back, × closes the session; session pane (ID, recording) and status line; direct button; keyboard; recent connections, favourites and automatic connection kept across pages, right click still offering the choice; nothing allowed | `web/src/pages/Terminal.test.tsx` |
| Files: a ticket of mode `sftp` needs `download` or `upload`, a shell ticket `connect`; another mode refused; the grant carries the mode; a gateway without `modes` gets `409` | `service.TestTerminalTickets` |
| Files through the relay: upload, folder, rename, list, download, missing file, remove; each reported as for an SFTP client; unknown requests and empty paths refused | `proxy.TestWebFiles` |
| Without `upload`, writes refused by the gateway and reported `denied`; without `download`, reads refused; a files ticket without either refused before the target; an unknown mode opens nothing | `proxy.TestWebFilesRefusesWhatTheActionsDoNotAllow` |
| A termination during an upload ends the session and reports it `interrupted` | `proxy.TestWebFilesEnds` |
| A download is acknowledged only once its report went through | `proxy.TestWebFilesDownloadNeedsItsReport` |
| One request at a time, answers by id, download between size and result, upload in chunks once accepted and waiting while the socket is full, nothing sent for a refused upload, closed channel | `web/src/lib/files.test.ts` |
| File browser: mode and accounts in the window, `sftp -P` command, ticket with `mode`, home listed, download with progress, folders, refusal shown, end of session; upload, new folder (name checked), rename, delete with confirmation; buttons as the actions allow; direct button | `web/src/pages/Terminal.test.tsx` |
| Panes: layouts grown and shrunk, new sessions placed in free panes, drag and drop and swap, the next hidden tab shown where one closed, moves between panes stopping at the edges, the keys read on Ctrl+Shift only and by physical key | `web/src/lib/split.test.ts` |
| Dividers: moved with the arrows and never under 15 %, back to equal on double click, both in a grid, none when zoomed; layout and sizes found again on the next visit, with the new session page while nothing is open; remembered values read back safely | `web/src/pages/Terminal.test.tsx`, `web/src/lib/split.test.ts` |
| Several sessions on the same target, numbered, each with its ticket; the asset card and the new session page list the open sessions to come back to; closing one leaves the other | `web/src/pages/Terminal.test.tsx` |
| One tree for every protocol, each asset with its kind's icon; a desktop opened in a tab with a ticket of mode `rdp`, the SQL workbench in the next tab, Redis offering a token for the computer's client from the connection window | `web/src/pages/Terminal.test.tsx` |
| Panes in the Terminal space: Ctrl+Shift+2 shows two sessions without reaching the shell, keys sent only to the pane with the focus, Ctrl+Shift+← moves the keys, grid with free panes, a new session in the free pane clicked, remove and show again, back to one pane with no session closed | `web/src/pages/Terminal.test.tsx` |
| Quick connect from the portal, ticket asked with the CSRF token, ticket only in the first message, output drawn with colours, keys and paste sent, exit and reconnect; refusals from the API and from the gateway; lost connection; termination | `web/src/pages/Connect.test.tsx` |
| Suggestions: command names in command place, the tab's lines first, secrets and space-led lines never kept, shell prompts found (not psql's), the line read from the screen (wrapped, text after the cursor, password prompt, alternate screen), drawn dimmed after the cursor | `web/src/lib/suggest.test.ts` |
| Suggestions in a session: `mk` shows `dir`, nothing sent before Tab, a typed character keeps it, Tab to the shell without a suggestion, the line run suggested next, Escape, a password without echo never kept, nothing in a full-screen program, nothing when turned off; the preference saved from the Terminal space | `web/src/pages/Connect.test.tsx`, `web/src/pages/Terminal.test.tsx`, `service.TestPreferencesEndpoints` |
| On the Compose stack, through nginx: foreign origin refused, a shell on the OpenSSH target, a line typed key by key, exit status 0, command lines `echo …` and `exit` reported, recording stored at the requested width, ticket used once | `e2e.TestSSHThroughTheGateway` (`scripts/ssh-e2e.sh`) |

## 5b. Suggestions while typing

[ADR-0041](../adr/0041-terminal-suggestions.md). While a command line is
typed after a shell prompt, its likely rest shows dimmed after the cursor:
first the most recent line run in this tab that begins with it, otherwise,
for the word in command place, a common Linux command (`mk` → `mkdir`).
Tab, → or End type it; Escape hides it until the next line; without a
suggestion Tab is the shell's completion. Nothing is suggested in
full-screen programs, at a password prompt, or with the view scrolled back.
The lines are kept in the tab's memory only, as the screen showed them,
never those that may hold a secret. Users turn it off in Settings → Display
or under the terminal theme of the Terminal space (`terminal_suggestions`).

## 6. Later

- Files: drag and drop, several selected at once, a download streamed to
  disk rather than held in memory, folders downloaded as an archive.
- Reachability of each asset in the tree, tags in the filter.
- Several terminals side by side.
- Recent connections and favourites kept on the server, to follow the user
  from one browser to another.
- Link detection, search in the scrollback, a font size setting.
- Session sharing: [SESSION-SHARING](SESSION-SHARING.md). Live monitoring: [LIVE-MONITORING](LIVE-MONITORING.md).
