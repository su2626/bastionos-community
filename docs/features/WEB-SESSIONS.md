# Web administration interfaces (web sessions)

Status: **implemented**. Decision:
[ADR-0125](../adr/0125-web-interfaces-as-assets.md). Builds on
[REMOTE-DESKTOPS](REMOTE-DESKTOPS.md) (the display and its recording) and
[ADR-0119](../adr/0119-target-address-guard.md) (the address guard).

## 1. Using it

An asset whose platform offers the protocol `web` (the platform **Web**, or
Linux, Unix, Windows and network devices with `web` added) opens its web
interface from **Mes accès**: the button **Interface web** of the chosen
account opens a tab (`/terminal?asset=…&account=…&mode=web`). The
interface appears signed in; the bar above it is that of the remote
desktops (clipboard per the account's `upload` and `download` actions, full
screen, reconnect), without Ctrl+Alt+Del.

The asset page has an **Interface web** section, changed in place with the
right to edit assets:

| Setting | Values |
| --- | --- |
| protocol | `https` (default) or `http` (a closed administration network only) |
| page path | the page opened first, `/` by default (`/ui/` for ESXi, `/#v1` for Proxmox, for example) |
| sign-in | `form` filled by BastionOS (default), `basic` (HTTP authentication), `none` |
| CSS selectors | optional: user name field, password field, sign-in button |

The port is that of the protocol `web` on the asset (443 by default; 8006
for Proxmox VE). With a self-signed certificate, the first session pins the
SHA-256 of its public key, shown on the asset page as **clé du certificat
web**; a later certificate with another key is refused
(`web_certificate_mismatch`) until it is forgotten there.

## 2. How it works

```
console ──WebSocket──▶ SSH gateway ──guacd (VNC)──▶ web-browser: Xvnc + Chromium
                           ▲                                      │
                           └──── per-session CONNECT proxy ◀──────┘
                                   │ asset's origin only, address guard,
                                   ▼ jump host or site connector
                                 asset
```

1. The console asks a ticket of mode `web`; the control plane decides it
   with `connect` for the protocol `web` and gives the gateway the web
   settings and the pinned key.
2. The gateway reads the account's password from OpenBao, checks the
   asset's certificate, opens a proxy for the session, and asks the
   `web-browser` service (mTLS) for a browser with the page, the proxy, the
   accepted key and the sign-in.
3. The service starts Xvnc (Unix socket) and Chromium (kiosk, fresh profile
   in a tmpfs, debugging pipe), signs in, and hands the gateway the VNC
   stream, which guacd draws and the gateway records.
4. When the tab closes, the browser and its profile are removed.

## 3. Configuration

| Variable | Where | Meaning |
| --- | --- | --- |
| `BASTION_SSH_BROWSER_ADDR` | SSH gateway | `host:port` of the browser service (`web-browser:4823`); empty: web sessions refused (`web_sessions_unavailable`). Needs `BASTION_SSH_GUACD_ADDR`. |
| `BASTION_BROWSER_ADDR` | web-browser | mTLS listener (`:4823`); the SSH gateway is the only peer allowed |
| `BASTION_BROWSER_MAX_SESSIONS` | web-browser | browsers at once (8); beyond, `web_sessions_busy` |
| `BASTION_BROWSER_SANDBOX` | web-browser | keep Chromium's sandbox (needs user namespaces) |

Compose runs the service on the internal network `browser`, shared with the
SSH gateway only. Helm: `webBrowser.enabled`, `internalTLS.secrets.webBrowser`
(`spiffe://<trustDomain>/web-browser`); with `networkPolicy.enabled` the
pod's only egress is the gateway.

## 4. Test lab

`scripts/lab-web.sh` starts `lab-web` (deploy/lab/webadmin) beside the
Compose stack: an HTTPS interface with a self-signed certificate, a sign-in
form drawn by JavaScript after a second, and `/basic/` behind HTTP
authentication. The script prints the two assets to create and the
certificate key; `scripts/lab-web.sh --state` shows the sign-ins the
interface accepted and refused.

The real sign-in is tested by `services/web-browser/internal/browser`
(`BASTION_TEST_CHROMIUM` and Xvnc installed), the proxy by
`services/ssh-gateway/internal/webproxy`, the session by
`internal/proxy` (`TestWebURL`, `TestWebCertificateTrustedOnFirstUse`, `TestWebDesktopArgs`), the asset settings and tickets by the
control plane's `TestWebAssets`.

## 5. Limits

See ADR-0125: Chromium without its own sandbox by default, browsers of
several sessions in one container, no URL audit beyond the recording, no
popups, content from another origin (a CDN) not loaded, Java consoles not
supported.
