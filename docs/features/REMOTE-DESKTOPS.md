# Remote desktops (RDP, VNC)

Status: **implemented**: Windows desktops over RDP and Linux or macOS
desktops over VNC, opened in the web console through the SSH gateway,
recorded and replayed. Decision:
[ADR-0067](../adr/0067-remote-desktops-through-guacd.md), amending
[ADR-0014](../adr/0014-graphical-protocols.md). Builds on
[SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md) and [SSH-RECORDINGS](SSH-RECORDINGS.md).

## 1. Using it

Desktops are opened from **Mes accès** (the workspace home page): an RDP or
VNC asset has a **Bureau RDP** or **Bureau VNC** button for the chosen account. `/desktops` still
lists the RDP and VNC accounts the user may connect to (asset, address,
protocol, port, account, with a filter), without a menu item. Either opens
the desktop in a tab of its own
(`/desktops/open?mode=rdp&asset=…&account=…`), which can be bookmarked.

The desktop fills the tab, scaled to fit it; its size follows the tab's
(sent to the desktop 400 ms after the last change). The bar above it shows
`account@asset`, the protocol and the state (connecting, recorded or not, or
why it ended), and:

- **Ctrl+Alt+Del**, which the browser would not pass on;
- **Clipboard**, with the access's actions: text sent to the desktop's
  clipboard (`upload`) and text the desktop copied (`download`);
- **Full screen**;
- **Reconnect**, once the desktop has ended.

Keys go to the desktop only while it has the focus (a click on it, or Tab);
a focused desktop is outlined.

## 2. Access

- An asset offers `rdp` (port 3389, on the built-in platform Windows) or `vnc`
  (port 5900, on the built-in platform macOS; add it to a Linux asset) like
  any protocol ([INVENTORY](INVENTORY.md)).
- Access policies decide for the protocol `rdp` or `vnc`: an SSH policy does
  not open a desktop. The action `connect` opens it; `upload` lets text go
  to the desktop's clipboard, `download` lets text come back.
- Only password accounts open a desktop: the password comes from OpenBao,
  reaches guacd only, and is never sent to the browser nor recorded. An RDP
  user `DOMAIN\user` signs in to that domain.
- Every desktop is a session like the others: listed, audited, ended by an
  administrator's termination, by the end of its access, by the gateway's
  drain, or by a panic freeze.

## 3. How it works

```
browser ──WSS /terminal/ws──▶ SSH gateway ──127.0.0.1──▶ guacd
  (guacamole-common-js)        │  ▲                         │
                               │  └── one-shot forward ◀────┘
                               └── direct / connector / jump host ──▶ desktop
```

- The console asks for a ticket (`POST /orgs/{id}/terminal-tickets`, mode
  `rdp` or `vnc`) and starts the web terminal with it, with the size and the
  pixel density of the view.
- The gateway dials the desktop by the asset's route, opens a forward on
  its loopback for one connection, and signs guacd in to it: guacd never
  dials a target and is reachable on the gateway's loopback only.
- guacd is asked only for what BastionOS allows: drive redirection, file
  transfers, printing, audio, microphone, SFTP, guacd's own recording and
  Wake-on-LAN are off; the clipboard follows the actions.
- The gateway relays Guacamole instructions both ways and filters them:
  the browser may send only the mouse, keys, touches, size and stream
  acknowledgements (and clipboard text with `upload`); file and pipe streams
  from the desktop, and its clipboard without `download`, are refused.

## 4. Recordings

The gateway records what it sends to the browser, encrypted like every
recording ([SSH-RECORDINGS](SSH-RECORDINGS.md)), before sending it; a
recording that cannot be written ends the desktop. The **Recordings** page
replays a desktop with play, pause and a position slider. Keys typed are
not recorded; what they do on screen is.

## 5. Deployment

- **Compose**: the `guacd` service (Apache's `guacamole/guacd:1.6.0`,
  pinned) runs in the SSH gateway's network namespace; the gateway has
  `BASTION_SSH_GUACD_ADDR=127.0.0.1:4822`. With `compose.ha.yaml`, `guacd-2`
  serves the second gateway. If the gateway container restarts on its own,
  run `docker compose up -d` so that guacd joins it again.
- **Helm**: `sshGateway.desktops.enabled` (on by default) adds a guacd
  sidecar to each SSH gateway pod; `sshGateway.desktops.guacd` sets its image
  and resources.
- `BASTION_SSH_GUACD_ADDR` must be a loopback address and needs
  `BASTION_SSH_WEB_ADDR`. Without it the gateway declares no desktops and
  the control plane refuses desktop tickets for it (`GATEWAY_OUTDATED`).
- The gateway must reach the desktops' ports (3389, 5900) as it reaches SSH
  ports; guacd needs no network of its own.

## 6. Native RDP clients

[ADR-0109](../adr/0109-native-rdp-clients.md). A desktop (RDP or VNC) also
opens in mstsc, Remmina or FreeRDP, through the gateway's RDP listener
(`BASTION_SSH_RDP_ADDR`, port 3389 by default, `BASTION_RDP_PORT` in
Compose). The user never sees the account's secret:

1. In « Mes accès », the **.rdp file** button asks the control plane for a
   native ticket (`client: native`): single use, five minutes, bound to the
   console session that passed MFA.
2. The file carries the gateway's address and the ticket as the user name,
   asks for no credentials and redirects the clipboard and drives only (no
   printers, smart cards, ports or sound).
3. The gateway speaks RDP to the client (TLS only, no NLA), redeems the
   ticket, then opens the desktop through guacd exactly as the browser does:
   same policy checks, same recording (fail closed), same end of session.

Without the file: `xfreerdp /v:bastion.example:3389 /u:<ticket> /p:x
+clipboard /drive:BastionOS,<folder>`.

Clipboard and exchange drive ([ADR-0135](../adr/0135-native-rdp-clipboard-drive-and-certificate-checks.md)):

- Text copied on the client is pasted on the desktop if the access allows
  `upload`, text copied on the desktop reaches the client if it allows
  `download`. Each copy is audited as a transfer `paste` or `copy` (size
  and SHA-256, never the text). Files and images are not carried.
- The desktop shows a drive `BastionOS`. On the client, it is the folder
  given to FreeRDP (`/drive:BastionOS,<folder>`), otherwise `\BastionOS`
  on the first redirected drive (`C:\BastionOS` with mstsc). Files are
  copied both ways every three seconds once they stop changing, under the
  same rights, each copy audited as an upload or download; deletions are
  not carried. 256 MiB per file at most (`BASTION_SSH_RDP_DRIVE_MAX_MB`).
- The drive needs `BASTION_SSH_RDP_DRIVE_DIR`, a folder shared by the
  gateway and guacd, which must run as the same user (Compose and Helm do
  it: volume `ssh-gateway-drives`, guacd as 65532).

- The listener's certificate is self-signed and derived from the SSH host
  key (its SHA-256 is logged at start), unless
  `BASTION_SSH_RDP_TLS_CERT_FILE` and `BASTION_SSH_RDP_TLS_KEY_FILE` name a
  certificate. The client warns once on a self-signed one.
- The keyboard layout is the client's (24 layouts of guacd).
- The `.rdp` file opens in full screen, at the size of the screen. That size
  holds for the whole session: back in a window, mstsc scales the picture.
- `BASTION_RDP_PUBLIC_PORT` on the control plane is the port written in the
  file (3389 by default), for a listener published on another port.

## 7. Limits

- No live view or sharing of a desktop yet.
- Command policies do not apply: a desktop has no command lines.
- Files reach a desktop only through the exchange drive of a native client.
- The target's RDP certificate is checked as the asset says (« vérification
  RDP » on its page): trusted on first use, then required
  ([ADR-0083](../adr/0083-rdp-certificate-pinning.md)), the default; a
  fingerprint given beforehand; or a certificate authority (the asset's or
  the system's) for the asset's name, renewals then accepted and audited
  ([ADR-0135](../adr/0135-native-rdp-clipboard-drive-and-certificate-checks.md)).
  A server that offers only standard RDP security is refused.
- No RemoteApp.
- RDP is tested up to guacd's parameters, not against a Windows server; VNC
  is tested against guacd 1.6.0 with a VNC server using VNC authentication.
