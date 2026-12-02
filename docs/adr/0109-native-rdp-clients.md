# ADR-0109: Native RDP clients through the SSH gateway

- Status: Accepted
- Date: 2026-11-29
- Builds on: [ADR-0067](0067-remote-desktops-through-guacd.md) (remote
  desktops through guacd), [ADR-0083](0083-rdp-certificates-trusted-on-first-use.md)
  (RDP certificates), the terminal tickets of ADR-0026

## Context

Remote desktops open in the browser only: the gateway relays what guacd
draws to the console over a WebSocket (ADR-0067). Administrators used to
`mstsc`, Remmina or FreeRDP want their own client, as they already use
`ssh` (`user#account@asset`) and native database clients. The comparable
products offer it, and a user must still never learn the account's
password, while each desktop stays decided, audited and recorded as in the
browser.

A plain RDP man in the middle (TLS and CredSSP towards both sides, relaying
the RDP stream) would give the best picture, but what it records is the
raw RDP stream: replaying it needs a whole RDP decoder (bitmap codecs,
drawing orders, RemoteFX, H.264 of the graphics pipeline), and it would be
a second way of reaching desktops next to guacd, with its own certificate
checks and credential injection.

## Decision

- **The gateway speaks RDP to the client, and guacd to the desktop.** An
  RDP listener on the SSH gateway (`BASTION_SSH_RDP_ADDR`, `:3389` in
  Compose, published as `BASTION_RDP_PORT`) accepts native clients. The
  desktop itself is opened exactly as in the browser: guacd, the gateway's
  own route to the target, the account's credential unwrapped from OpenBao,
  the certificate trusted on first use then required, every redirection
  off. What guacd draws is composed by the gateway into the client's screen
  and sent as RDP bitmap updates; the client's keys and mouse are sent to
  guacd. The same code reaches VNC desktops: a VNC asset opens in `mstsc`
  too.
- **The recording is the same.** The gateway records what guacd sends, as
  for the browser: the console's player replays a native session like any
  other, and recording stays fail closed. Live supervision and termination
  work the same.
- **A ticket in a `.rdp` file.** *My access* offers, for each RDP or VNC
  account, *Open in my RDP client*: the console asks for a terminal ticket
  with `client: native` and downloads a `.rdp` file whose user name is the
  ticket. The ticket is the one of the browser (single use, bound to the
  console session that asked for it, with its second factor, decided again
  and audited at redemption), valid 5 minutes instead of 30 seconds so that
  the file can be opened and the certificate accepted. The client sends it
  inside TLS (Client Info PDU), never in the clear X.224 cookie. A client
  without the file gives the ticket as its user name or password
  (`xfreerdp /u:<ticket>`).
- **TLS only towards the client.** The listener selects TLS (no CredSSP:
  the ticket is the credential, and the account's password is never asked
  for nor sent to the client) and refuses standard RDP security. Its
  certificate is `BASTION_SSH_RDP_TLS_CERT_FILE` and `_KEY_FILE` (read again
  when renewed), the installation's public certificate in practice. Without
  them, a self-signed ECDSA certificate derived from the gateway's SSH host
  key: the same on every start and every replica sharing the key, so that a
  client asked to trust it once is not asked again.
- **Nothing else crosses.** Static virtual channels the client asks for are
  joined but nothing is sent or read on them: no drive, printer, smart
  card, audio or clipboard redirection, no dynamic channels. The clipboard
  of native clients is not supported yet (it would take the `cliprdr`
  channel, with the grant's upload and download as in the browser).
- **The keyboard follows the client.** The client's keyboard layout (in its
  core data) chooses guacd's `server-layout` among guacd's own layouts, and
  each scan code is turned into the key that layout gives it, which guacd
  turns back into the same scan code: the desktop receives the keys the
  user pressed, with the layout the user has, as with a direct connection.
  An unknown layout is US English.
- **What the client is told.** A refused ticket, a refused access, an
  unavailable target or the end of the session are sent as *Set Error Info*
  before the disconnection, so that `mstsc` shows a reason (*the server
  denied the connection*, *disconnected by an administrator*…).

## Consequences

- One more port to publish (3389 by default); the installer opens it next
  to SSH.
- The picture is re-encoded: uncompressed bitmaps of what changed. It is
  fine on a local network, heavier over a slow link than a direct RDP
  connection; RDP 6 planar compression is the next step if needed. No
  multi-monitor, the desktop keeps the size the client asked for (a VNC
  desktop of another size is drawn in its top left corner).
- guacd's keymaps (Apache License 2.0) are embedded, with their notice, to
  read scan codes the way guacd writes them.
- Accounts reached through an access relay (ADR-0043) do not open native
  desktops: the relay carries SSH and Telnet only.

## Acceptance

- `xfreerdp /v:bastion:3389 /u:<ticket>` and `mstsc` with the downloaded
  file show the desktop, keys and mouse work, the session appears in the
  history, recorded, and replays in the console.
- A used or expired ticket, a refused access and a stopped recording refuse
  the session with a reason; nothing reaches the target.
- No password reaches the client; no channel other than the display, keys
  and mouse is open.
