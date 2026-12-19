# ADR-0130: The BastionOS client, and the user's own programs through the bastion

- Status: Accepted (2026-12-15)
- Date: 2026-12-15
- Builds on: [ADR-0026](0026-web-terminal.md) (terminal tickets),
  [ADR-0032](0032-postgresql-gateway.md) (database tokens),
  [ADR-0109](0109-native-rdp-clients.md) (native RDP clients),
  [ADR-0118](0118-agpl-core.md) (AGPL core)

## Context

Everything opens in the browser (terminal, files, desktops, SQL
workbench), and native clients already work by hand: `ssh
'user#account@asset'@bastion` with the user's password and second factor,
a `.rdp` file whose user name is a ticket (ADR-0109), a database token as
a client's password (ADR-0032). What the comparable products have and
BastionOS lacks is the step between the two: a click in the portal that
opens the user's own program (PuTTY, mstsc, WinSCP, DBeaver…) already
connected through the bastion, and an application that holds the portal
in a window of its own. Administrators ask for it, and it is the most
visible gap for a team moving from those products.

A program on the user's computer that a web page can start is an attack
surface: a URL handler takes input from any page the user visits, and the
program it starts takes arguments. Nothing of the account's secrets may
reach the computer, and every connection stays decided, audited and
recorded by the gateways as today.

## Decision

### What is built

- **A desktop client** in `clients/desktop` (Tauri 2, Rust; the system's
  web view: WebView2, WKWebView, WebKitGTK), for Windows, macOS and Linux.
  Its main window shows the console of a bastion the user added in its
  settings (https only, the console's address and nothing else), with the
  user's normal sign-in, second factor and SSO. A menu switches between
  bastions and opens the settings.
- **Programs chosen per kind of access**: terminal (OpenSSH, Windows
  Terminal, PuTTY; Terminal or iTerm2; x-terminal-emulator, GNOME
  Terminal, Konsole), files (WinSCP, FileZilla, Cyberduck), desktops
  (mstsc, Windows App, FreeRDP, Remmina) and databases (DBeaver, or the
  command line clients psql, mysql, sqlcmd, redis-cli in a terminal), or
  any other program with its arguments (`{host}`, `{port}`, `{user}`,
  `{password}`, `{asset}`, `{account}`, `{file}`).
- **The `bastionos://` scheme**, registered by the installers, so that the
  same buttons work from a browser too.

### How a launch goes

1. In *My access*, the console offers *My terminal*, *My file client*,
   *My RDP client* and *My database client* next to the browser's ways
   (always inside the client; in a browser once the user ticks *Also open
   in my software*).
2. The console asks for a **launch code**: `POST
   /orgs/{orgId}/launch-codes` with the account, the asset and the kind
   (`ssh`, `sftp`, `rdp`, `vnc`, `database`). The access is decided now so
   that a refusal shows at once. The code is single use, valid 60
   seconds, bound to the console session (migration 0096, `launch_codes`,
   only the hash of its random part kept), and holds no secret of the
   account. Not through an access relay.
3. The console opens `bastionos://launch?bastion=<host[:port]>&code=<code>`.
   Inside the client, the window catches it before navigating; from a
   browser, the system hands it to the client (a running client receives
   it).
4. The client refuses a link for a bastion that is not in its settings,
   then **redeems the code** with that bastion: `POST
   /launch-codes/redeem`, public, over https with the system's
   certificate store, no redirect followed. The control plane checks that
   the session that asked is still open, with its second factor, from
   inside, decides the access again, and issues what the program needs:
   a **native ticket** of 5 minutes for a terminal, a file client or a
   desktop, or a **database token** of one hour (the shortest) for a
   database client. The answer names the BastionOS user, the account and
   the asset.
5. A link that did not come from the console's own window is shown to
   the user first (*A link asks to open root@web-01, as bob on the
   bastion Lab, with PuTTY*), and opens only on *Open*.
6. The client checks every field of the answer, then starts the program,
   one value per argument, never through a shell.
7. The gateways redeem the ticket or the token as any other: decided
   again, audited, recorded, supervised, terminated as today.

### Native SSH and SFTP clients by ticket

The SSH gateway now accepts a ticket of the console as the **login name**
(64 characters of base64url, `ssh -p 22 <ticket>@bastion`): no password
nor second factor is asked, the control plane redeems the ticket for the
session that asked for it. Only tickets of mode `ssh` (needs `connect`) or
`sftp` (needs `download` or `upload`) open there; a desktop's, an ad hoc
command's, a rotation's or a Telnet ticket is refused. `client: native`
tickets may now be asked for modes `ssh` and `sftp` too (5 minutes). The
usual sign-in (`user#account@asset`, password, second factor) is
unchanged.

### Threat model

| Threat | Answer |
| --- | --- |
| A web page opens `bastionos://` links with arguments of its choice | A link carries a host and a code only; any other parameter, a second value, an unknown bastion or a malformed code is refused; nothing in a link reaches a program. |
| Argument injection (`-oProxyCommand=…`, `/v:` tricks, `.rdp` lines) | Values come from the bastion, not the link, and each is checked: host as a DNS name or address not starting with a dash, port, ticket charset, database user without quotes, pipes, percent, dollar, control characters or a leading dash, token charset. Programs get one argument per value, no shell. |
| A hostile page in the client's window calls the client | The console's pages get no capability: every command of the client (and of its plugins) is refused to them (checked: `get_settings not allowed on window "main"`). Only the local settings page holds them. The page learns only `window.bastionosClient`. |
| A user of the same bastion makes a victim open the attacker's session (login confusion) | A code is bound to the session that asked; a link that did not come from the console's own window needs the victim's *Open* after seeing the BastionOS user, the account and the asset. |
| A code is intercepted | Single use, 60 seconds, useless once the console session ends; what it turns into is the ticket of the browser, decided and audited again. |
| A fake bastion | The client talks only to bastions the user added, in https verified by the system's store; redirects are not followed. |
| The database token on the computer | One hour, revocable in the console; given by environment (`PGPASSWORD`, `MYSQL_PWD`, `SQLCMDPASSWORD`, `REDISCLI_AUTH`) to command line clients, whose script is private (0700) and removed as it starts; DBeaver gets it as an argument (visible to the user's own processes), not saved. A masked account is refused (workbench only, ADR-0108). |
| Files left behind | `.rdp` files (ticket of 5 minutes) and scripts are written in the client's cache folder, 0600/0700, and removed after 5 minutes. |
| A tampered installer | Windows installers signed through SignPath (open source program, builds of the public repository on GitHub-hosted runners), checksums published with the release. macOS ad hoc signed until an Apple Developer ID exists. |

### Edition

**Community**, for the client and the launches: it is the access path of
every user, open source under the AGPL like the core (ADR-0118), which is
also what SignPath's free program for open source requires. Enterprise
functions keep their own gates (SQL Server and Oracle accounts exist only
in Enterprise; the access relay's users have no launches).

### Distribution and signing

`.github/workflows/desktop-client.yml`: tests and a Linux build of every
change on our runners; in the public copy `bastionos-community`, the
Windows (NSIS, MSI), macOS (universal DMG) and Linux (deb, rpm, AppImage)
installers, signed for Windows by SignPath once its token and slugs are
set, attached to the release of each version tag with their checksums.
Joining SignPath's program and an Apple Developer account are the owner's
steps.

## Consequences

- One more component to ship and keep current with the web views (Tauri
  and its plugins); the client follows the core's version.
- `POST /launch-codes/redeem` is public, limited as the sign-in; a
  redemption issues the same ticket or token the console would.
- Native SSH clients without the console are unchanged; with it, a user
  without a password (SSO) can use PuTTY or WinSCP too.
- Not in this version: Oracle (needs a service name) and Kubernetes (a
  kubeconfig) launches, MongoDB in DBeaver Community, the gateway's SSH
  host key handed to the client (trusted on first use by the program, as
  today), RemoteApp-like published applications, launches through an
  access relay, automatic updates of the client.

## Acceptance criteria

- A member with `connect` on an SSH account opens it in PuTTY (or the
  chosen terminal) from *My access* in one click, without typing a
  password; the connection appears, recorded, in the sessions as any
  other.
- With `download` only, *My file client* opens WinSCP or FileZilla on the
  account; a shell is refused.
- *My RDP client* opens mstsc (FreeRDP, Remmina) on the account with a
  ticket of 5 minutes; *My database client* opens DBeaver or psql with a
  token of one hour.
- A code is refused when used twice, after 60 seconds, after the console
  session ended, or when the access was withdrawn meanwhile.
- A link for a bastion not in the settings, with another parameter, or
  with a malformed code opens nothing; a link from a browser asks first.
- The console's pages in the client cannot call any command of the
  client.
- Tests: `TestLaunchCodes`, `TestDesktopTickets` (control plane),
  `TestNativeSSHTicket`, `TestNativeSSHTicketRefusals` (SSH gateway),
  `launcher.test.ts` (console), `cargo test` in `clients/desktop`.
