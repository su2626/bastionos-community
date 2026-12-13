# ADR-0125: Web administration interfaces as assets

- Status: Accepted (2026-12-12)
- Date: 2026-12-12
- Builds on: [ADR-0067](0067-remote-desktops-through-guacd.md) (desktops
  drawn by guacd), [ADR-0083](0083-rdp-certificate-pinning.md) (certificates
  trusted on first use), [ADR-0119](0119-target-address-guard.md)
  (addresses that are never targets)

## Context

Much of what an administrator manages has no SSH or RDP access worth the
name, only a web interface: Proxmox VE, iDRAC and iLO, vCenter and ESXi,
firewalls (pfSense, OPNsense, FortiGate), NAS, switches, printers. Today
the bastion protects the SSH session to a hypervisor and leaves its web
console, which can do more, outside: the administrator opens it from a
workstation, with a password they know, and nothing is recorded.

Two designs are common:

1. **A reverse proxy.** The bastion publishes the interface under its own
   name and forwards HTTP. The user's browser runs the interface's code,
   receives its cookies and can save the password; rewriting absolute links,
   WebSockets (the noVNC console of Proxmox), and interfaces that check
   their own host name is fragile; and the recording is a log of requests,
   not what the user saw.
2. **A browser on the bastion's side**, whose screen is sent to the user
   like a remote desktop. The user's machine receives pixels only: no
   cookie, no script of the interface, no password, and the recording is
   the session as seen.

Engineering rule: every session is recorded, credentials stay in OpenBao
and are never shown to the user.

## Decision

### 1. An asset protocol `web`

A protocol `web` (default port 443) joins the protocols of the platforms
`linux`, `unix`, `windows` and `network`, and a new platform `web`
(category `web`) holds interfaces with no other access. An asset that
offers `web` carries its web settings (`web_settings`, migration 0093):

- `scheme`: `https` (default) or `http`;
- `path`: the page opened first (default `/`);
- `login_mode`: `form` (default), `basic` (HTTP authentication) or `none`;
- optional CSS selectors for the user name field, the password field and
  the submit button, for forms the automatic detection misses.

Accounts, rules, approvals, panic mode and the address guard apply
unchanged: a web session is a connection like any other, with a ticket of
mode `web` (`/terminal-tickets`), decided by `connect` for the protocol
`web`.

### 2. A browser on the bastion's side, drawn like a VNC desktop

A new service, `web-browser` (`services/web-browser`), runs one Chromium
per session in kiosk mode, on a virtual display (TigerVNC's Xvnc) that
listens on a Unix socket only. The SSH gateway asks it to start a browser
over mTLS (`spiffe://<domain>/web-browser`, the gateway its only allowed
peer), takes the VNC stream through the same connection, and hands it to
guacd like a VNC desktop ([ADR-0067](0067-remote-desktops-through-guacd.md)):
the console shows it in a tab, and the recording and its replay are those
of the desktops. A browser stops when its session ends, and after 30
seconds if no display is taken. Each browser has a fresh profile in a
tmpfs, deleted at the end: no cookie, history or cache outlives a session.

### 3. The browser reaches the asset and nothing else

The browser has no route of its own. Compose puts it on an internal network
shared with the SSH gateway only; Helm runs it in its own pod whose
NetworkPolicy allows no egress but the gateway's pods. Chromium is started
with the gateway's per-session proxy as its only proxy, and with every name
resolved to nothing except the proxy's address.

For each session the gateway opens an HTTP CONNECT proxy
(`ssh-gateway/internal/webproxy`) that:

- accepts connections from the browser service's address only;
- opens the asset's origin (scheme, address, port) and refuses any other
  host or port, so a link, redirect or script cannot make it reach another
  machine, the stack's services or the Internet;
- dials the asset like every gateway connection: through the address guard
  ([ADR-0119](0119-target-address-guard.md)), the asset's jump host or site
  connector.

### 4. Certificates

The gateway reads the asset's certificate before starting the browser. A
certificate a public authority vouches for is accepted as is. Any other
(the self-signed certificates of iDRAC, Proxmox, ESXi) is trusted on first
use like RDP certificates ([ADR-0083](0083-rdp-certificate-pinning.md)):
the SHA-256 of its public key is kept on the asset (`web_certificate`),
shown on the asset page, and required afterwards. Chromium is told to
accept that public key and no other (`--ignore-certificate-errors-spki-list`);
a different key refuses the session with `web_certificate_mismatch` until
someone with the right forgets the pinned one on the asset page. The user
can never click past a certificate error (`SSLErrorOverrideAllowed` off).

### 5. Sign-in with the stored credential

The gateway reads the account's password from OpenBao, as for SSH or RDP,
and passes it to the browser service with the session; it is never sent to
the user's browser, never written to disk, never in a log.

- `form`: the service watches the page through Chromium's debugging pipe
  (never a port) and, when a visible password field appears on the asset's
  origin, types the user name and password into the form and submits it
  (the selectors when given, otherwise the visible text field before the
  password, then Enter). At most three sign-ins a session;
  a password left in the field is cleared.
- `basic`: the service answers the HTTP authentication challenges of the
  asset's origin, at most three times; a challenge from a proxy or another
  origin is refused.
- `none`: nothing is filled, for interfaces with their own single sign-on.

### 6. The browser is locked down

Managed policies of the image: no developer tools, downloads, printing,
file dialogs, password manager, autofill, sign-in or sync, extensions,
`chrome://`, `file://`, `view-source:` or `javascript:` URLs; no camera,
microphone, geolocation or notifications; WebRTC only through the proxy.
The clipboard between the user and the session follows the account's
`upload` and `download` actions, like the desktops.

### 7. Edition: Community

Web interfaces are in Community, like SSH, RDP, VNC, databases and
Kubernetes:

- they are a protocol of access, and every protocol of access is in
  Community; the paid editions sell scale, organization and governance
  (SSO, multiple organizations, approval workflows, high availability),
  not the right to reach a kind of machine;
- recording and credentials kept in OpenBao are rules of the core for every
  session: a web console left outside the bastion is the gap an evaluator
  notices first;
- the import of Proxmox and VMware is in Community
  ([ADR-0121](0121-hypervisor-import.md)), and a hypervisor imported without
  its web console would be half an answer;
- the product's parity list had already placed "web application access
  with credential filling" in Community.

### 8. Deployment

- Compose: service `web-browser` (image `bastionos/web-browser`, Debian
  trixie with Debian's Chromium and TigerVNC), internal network `browser`,
  `/tmp` in a tmpfs, `BASTION_SSH_BROWSER_ADDR=web-browser:4823` on the SSH
  gateway, a development mTLS certificate from `scripts/dev-secrets.sh`.
  Without `BASTION_SSH_BROWSER_ADDR`, web sessions are refused with
  `web_sessions_unavailable`.
- Helm: `webBrowser.enabled` (off by default), with
  `internalTLS.secrets.webBrowser` and the desktops of the SSH gateway.
- `BASTION_BROWSER_MAX_SESSIONS` (8) browsers at once per service; each
  takes 300 to 500 MB. Beyond, `web_sessions_busy`.
- Test lab: `scripts/lab-web.sh` and `deploy/compose/compose.lab-web.yaml`
  (an HTTPS interface with a sign-in form drawn by JavaScript and a page
  behind HTTP authentication, which counts the sign-ins it sees).

## Consequences

- Administrators open web consoles from the bastion, signed in, without
  knowing the password; the sessions are recorded like desktops.
- No HTTP rewriting: interfaces work as in a local browser, WebSocket
  consoles (Proxmox noVNC, iDRAC virtual console in HTML5) included.
- One more image and service; memory grows with the number of web sessions
  (about 400 MB each).

### Limits and residual risks

- Chromium runs without its own sandbox by default (it needs user
  namespaces the hardened containers do not grant); the container's
  isolation (no capability, read-only root, its own network, no egress but
  the gateway) is the boundary. `BASTION_BROWSER_SANDBOX=true` keeps the
  sandbox where the runtime allows it. Browsers of several sessions share
  one container: a renderer exploit could reach another session's browser
  in the same service. Deployments that need more run several services or
  one per sensitive asset.
- The recording is the screen: the URLs visited and the requests made are
  not audited separately (later work).
- Popups and new windows are not managed yet (kiosk mode, one window);
  interfaces that need a native plug-in (Java consoles of old iLO/iDRAC) do not work.
- A form the detection misses needs its selectors; a sign-in in two steps
  (user name, then password on a second page) gets its password when the
  password page appears; the user name page may need to be filled by hand.
- An interface that serves content from another origin (a CDN for its
  scripts) loads without it: only the asset's origin is reachable.
