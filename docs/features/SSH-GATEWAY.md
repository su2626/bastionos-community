# SSH gateway (EP-SSH-01)

Status: **implemented**: sign-in through the control plane, connection
decision, wrapped credential unwrapped once by the gateway, target host
keys trusted on first use, interactive shells and commands relayed,
connection history, session recording ([SSH-RECORDINGS](SSH-RECORDINGS.md),
EP-SSH-04). SFTP is in [SSH-FILE-TRANSFERS](SSH-FILE-TRANSFERS.md) (EP-SSH-03), command
records in [SSH-COMMANDS](SSH-COMMANDS.md) (EP-SSH-06), the web terminal
in [SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md) (EP-SSH-02). Decision:
[ADR-0005](../adr/0005-gateway-authorization.md) (as amended); SSH keys and
the terminal menu: [ADR-0161](../adr/0161-ssh-keys-and-terminal-menu.md). Builds on
[ACCESS-POLICIES](ACCESS-POLICIES.md), [ACCOUNT-SECRETS](ACCOUNT-SECRETS.md)
§5 and [MFA](MFA.md).

## 1. How a user connects

```sh
ssh -p 2222 'alice#root@web-01'@bastion.example.com
ssh -p 2222 'alice#root@web-01#acme'@bastion.example.com   # in several organizations
```

The login name is `<user>#<account>@<asset>`, optionally followed by
`#<organization slug>`:

- `<user>` is the BastionOS user (user names never contain `#`);
- `<account>` is the account's user name on the asset, compared exactly; it
  may contain `@` (the asset follows the last `@`);
- `<asset>` is the asset name, compared without case;
- the organization is needed only when the user belongs to several
  organizations that have that account on an asset of that name
  (`AMBIGUOUS_TARGET` otherwise).

The user gives their BastionOS password, then a code of their
authenticator app (or a recovery code) when they have one. An
administrator who must use a second factor and has not set one up is
refused: the app is set up in the web console only.

**With a key.** A key registered in Settings › **SSH keys** replaces the
password; the code is still asked. Keys are Ed25519, ECDSA or RSA from 2048
bits, 20 at most per user, and are made by the browser or pasted. BastionOS
holds public keys only. A key it does not know is refused and the client goes
on to the password. A client that holds many keys should name the right one:
`ssh -i <key> -o IdentitiesOnly=yes …`.

**Without a target**, the login name is the user alone and a menu opens:

```sh
ssh -p 2222 alice@bastion.example.com
```

It lists the machines the user may open now over SSH (Telnet for those
without SSH), one line per account, with their platform and their
description (remarks) where the terminal is wide enough.

| Key | Effect |
|---|---|
| letters, Backspace | filter on everything known of a machine, its folder and remarks included; several words must all match |
| arrows, PgUp, PgDn, Home, End | choose |
| Enter | connect; the end of the session comes back to the menu. On a folder: open or close it |
| Right | details of the machine: protocol, organization, folder, login name to go straight to it, whole remarks; Left or Escape comes back. On a folder: open it |
| Tab | the machines in their folders, or back to the list. Left closes a folder or goes to the one above |
| Escape | clear the filter |
| Ctrl-R | read the list again |
| Ctrl-C, Ctrl-D | leave (while connecting: cancel) |

The menu needs a terminal: commands, `scp`, `sftp` and port forwarding take a
login name with a target. It closes after 10 minutes without a key.

## 2. Control plane: the gateway API

JSON over the internal mTLS listener (`BASTION_INTERNAL_ADDR`, EP-PLAT-04),
package `gatewayapi`. Only a peer whose certificate names
`gateway/ssh` (or an instance below it) is served.

| Operation | Result |
|---|---|
| `POST /internal/v1/gateway/login {username, password, client_address, relay_id?}` | `200 {session, mfa_state, user_id, username}`; `401 INVALID_CREDENTIALS`, `429 RATE_LIMITED`, `403 MFA_ENROLL_REQUIRED`; `403 RELAY_REFUSED` for every user who came through an external access portal (`relay_id`), until external members exist ([ADR-0043](../adr/0043-access-relay.md)) |
| `POST /internal/v1/gateway/ssh-key/check {username, public_key, client_address, relay_id?}` | `204` when the key is one of the user's; `401 INVALID_CREDENTIALS` otherwise, the same for an unknown or disabled user. Asked before the client signs: nothing is opened or audited |
| `POST /internal/v1/gateway/ssh-key/login {username, public_key, client_address, relay_id?}` | As `login`, once the gateway has verified the signature; the session is audited with the method `ssh_key`. `403 SSO_REQUIRED`: a user of single sign-on who has not signed in through it for 7 days. `403 PASSWORD_EXPIRED` (also of `login`): a directory user who has to change their password there first |
| `POST /internal/v1/gateway/targets {session, client_address, relay_id?}` | `200 {items: [{org, org_name, asset, address, account, protocol, platform, folder, remarks}], truncated}`: what the menu shows, from the access policies; it grants nothing |
| `POST /internal/v1/gateway/session {session, …}` | `204`: keeps the session of a menu in use from its idle expiry |
| `POST /internal/v1/gateway/mfa {session, code, client_address}` | `200 {session}` (a new session); `401 INVALID_CODE` (counts towards the lockout), `401 UNAUTHENTICATED`, `429`, `503 UNAVAILABLE` |
| `POST /internal/v1/gateway/logout {session}` | `204` |
| `POST /internal/v1/gateway/connections {session, account, asset, org?, protocol: "ssh", client_address, enforces_actions}` | `200` grant: connection ID, organization, asset, address and SSH port, account user name, credential type, **wrapped credential**, trusted host key, actions, expiry. `403 ACCESS_DENIED {reason}`, `404 TARGET_NOT_FOUND`, `409 AMBIGUOUS_TARGET`, `409 NO_SECRET`, `409 GATEWAY_OUTDATED` (a grant without `connect` asked by a gateway that does not send `enforces_actions: true`, such as a previous version during a rolling upgrade; recorded as a denied decision with reason `gateway_outdated`), `401 UNAUTHENTICATED`, `503 UNAVAILABLE` |
| `POST /internal/v1/gateway/terminal {ticket, enforces_actions}` | `200` grant, as above, for the console session that asked for the web terminal ticket; `401 UNAUTHENTICATED` for an unknown, used or expired ticket or a console session no longer valid ([SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md) §2) |
| `POST /internal/v1/gateway/connections/{id}/host-key {org_id, key}` | `204`: first key of the asset trusted, or the known key; `409 HOST_KEY_MISMATCH` (the connection fails) |
| `POST /internal/v1/gateway/connections/{id}/rdp-certificate {org_id, fingerprint}` | RDP desktops (ADR-0083). `204`: first certificate of the asset trusted, or the known one; `409 CERTIFICATE_MISMATCH` (the connection fails) |
| `POST /internal/v1/gateway/connections/{id}/start {org_id}` | `204`; `409 CONNECTION_STATE` |
| `POST /internal/v1/gateway/connections/{id}/end {org_id, failed?, reason?}` | `204` (idempotent) |
| `POST /internal/v1/gateway/connections/{id}/recordings {org_id, channel, …}` | `204`: a channel's recording ([SSH-RECORDINGS](SSH-RECORDINGS.md) §5) |
| `POST /internal/v1/gateway/connections/{id}/transfers {org_id, items}` | `204`: up to 100 SFTP file operations, each with an ID the gateway chooses; a known ID is skipped ([SSH-FILE-TRANSFERS](SSH-FILE-TRANSFERS.md) §3). `400` for a malformed item, `409 CONNECTION_STATE` before the connection started or for another instance |
| `POST /internal/v1/gateway/connections/{id}/commands {org_id, items}` | `204`: up to 100 commands, each with an ID the gateway chooses; a known ID is skipped, except that a report with an exit status fills the exit status of its `exec` command once ([SSH-COMMANDS](SSH-COMMANDS.md) §3). `400` for a malformed item, `409 CONNECTION_STATE` before the connection started or for another instance |
| `POST /internal/v1/gateway/connections/{id}/command-reviews {org_id, channel, source, command, redacted, policy}` | `200 {id, status, expires_at}`: holds a command a `review` policy matched ([ADR-0076](../adr/0076-command-review.md)); `409 UNAVAILABLE` when the policy no longer holds commands (the gateway refuses it), `409 CONNECTION_STATE` before the connection started or for another instance |
| `POST /internal/v1/gateway/connections/{id}/command-reviews/{rid}/wait {org_id, wait_seconds}` | `200 {id, status, expires_at, reviewer, comment}` once decided or after at most `wait_seconds` (≤ 20); only `approved` lets the command run |
| `POST /internal/v1/gateway/connections/{id}/rotation {org_id, outcome, reason}` | `204`: the outcome (`succeeded`, `failed`, `uncertain`) of the password rotation the connection made ([PASSWORD-ROTATION](PASSWORD-ROTATION.md)); `409 CONNECTION_STATE` for another gateway's connection, one that made no rotation, or a rotation already reported |
| `POST /internal/v1/gateway/rotations/claim {wait_seconds, enforces_actions, jumps, connectors}` | `200` a grant of mode `rotate` for the oldest rotation a module asked for ([ADR-0077](../adr/0077-module-rotations.md)), decided for the user it runs as; `204` when none came within `wait_seconds` (0 to 20) |
| `POST /internal/v1/gateway/connections/{id}/heartbeat {org_id}` | `200 {terminate}`: records `last_seen_at`; `terminate` is true once an administrator asked for the connection to end (§6). `409 CONNECTION_STATE` when the connection has ended or belongs to another instance |
| `POST /internal/v1/gateway/relays/sync {relays: [{id, connected, connections, key_mismatch?}]}` | Relay entry only (identity `entry`, [ADR-0043](../adr/0043-access-relay.md)): records the links this replica (`X-Bastion-Gateway-Instance`) holds and the key mismatches it met, and answers `200 {relays: [{id, org_id, name, address, host_key}]}`, every relay to dial; the entry ends its links to any other |

- **Sign-in** opens an ordinary control plane session for the user
  (password, lockout, per-address limit, audit: the same code as the web
  console, ADR-0019 and ADR-0022). The gateway keeps its token in memory
  for the life of the SSH connection and revokes it at the end. A
  connection needs a session whose second factor is complete.
- **The decision** is the access policy evaluation
  ([ACCESS-POLICIES](ACCESS-POLICIES.md)) with protocol `ssh`, the client
  address and the current time. Every decision, allowed or refused, is
  audited as `access.decision` in the organization, with the matched
  policies. The user is never told why a connection was refused; the
  gateway is (for its logs).
- **The credential** is the account's secret version, response-wrapped for
  the gateway (single use, 60 s, [ACCOUNT-SECRETS](ACCOUNT-SECRETS.md) §5).
  The control plane never reads it.
- **Connections** are recorded (`connections`, never deleted):
  `authorized` → `active` → `closed` or `failed`, with a reason. Only the
  gateway instance that asked may move its connections on. A connection
  lasts at most 8 hours (ADR-0005); `session.started` and
  `session.ended` are audited.
- **Host keys** are trusted on first use: the first key a target presents
  is recorded on the asset (`assets.ssh_host_key`, audited as
  `admin.change` `ssh_host_key.trusted`); afterwards any other key fails
  the connection (`host_key_mismatch`). Removing a recorded key (host
  reinstalled) comes with the asset page of the console.

## 3. Gateway: the SSH listener

Package `proxy` of `services/ssh-gateway`. Enabled by
`BASTION_SSH_HOST_KEY_FILE` (the gateway's host key, OpenSSH or PKCS#8
PEM; Compose generates one with `scripts/dev-secrets.sh`, the Helm chart
mounts the Secret named in `sshGateway.hostKeySecret`, see
[DEPLOYMENT-AND-HA](../deployment/DEPLOYMENT-AND-HA.md)) on
`BASTION_SSH_ADDR` (default `:2222`). The gateway refuses to start with
it but without internal mTLS to the control plane or an OpenBao identity.
Where clients reach it from outside is told to the control plane by
`BASTION_SSH_PUBLIC_HOST` and `BASTION_SSH_PUBLIC_PORT`, for the command
the console shows ([SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md)).

`BASTION_SSH_ENTRY_ADDR` adds a listener for the users who came through
an external access portal ([ADR-0043](../adr/0043-access-relay.md)). Only the relay
entry reaches it, over internal mTLS (identity `entry`). It sends one line
first, `BASTION-ENTRY/1 <relay id> <user address>`, within 10 s, then the
user's bytes. The gateway signs the user in as on the SSH listener, with
that address and the relay; the control plane refuses them for now.

1. **Sign-in** uses keyboard-interactive authentication: password, then
   the authenticator code when the user has one. A refusal shows only what
   the user may know ("Access denied.", "No such account on that asset.",
   a hint for an ambiguous asset, "Set up your authenticator app in the
   web console first."), never the policy that refused. Three attempts per
   connection; the sign-in must finish within 3 minutes. Every control
   plane session opened for a refused attempt is revoked.
2. **Credential**: the gateway checks that the wrapped credential is the
   account's (`orgs/<org>/accounts/<account>`), unwraps it once
   ([ACCOUNT-SECRETS](ACCOUNT-SECRETS.md) §5) and keeps it in memory only
   for the connection to the target: password (also answering
   keyboard-interactive prompts) or private key with its passphrase.
3. **Target**: the gateway connects as the account within 10 seconds. The
   host key is compared with the one the control plane trusts, or sent to
   it on the first connection; a different key refuses the connection and
   the user is told the host key changed. An asset in a zone is reached
   through the zone's jump host ([ADR-0040](../adr/0040-zones-and-jump-hosts.md)):
   the gateway signs in on it as the jump account (its own credential,
   checked and unwrapped the same way), checks its host key as its own,
   then runs SSH to the target inside a `direct-tcpip` channel. The jump
   host sees only an encrypted stream. A zone behind a site gateway
   ([ADR-0042](../adr/0042-site-connectors.md)) works the same way, over
   a link the connector opened: the gateway holds no link to it
   (`connector_not_connected`) or the connector refuses the destination
   (`connector_refused`), and the user is told which.
4. **Relay**: session channels only, with `pty-req`, `shell`, `exec`,
   `window-change`, `signal` and `break`; exit status and signals come
   back. `pty-req`, `shell` and `exec` need the `connect` action of the
   decision ([ADR-0024](../adr/0024-policy-actions.md)); a grant without
   it runs nothing. The `sftp` subsystem is relayed when the decision has
   `download` or `upload`, through a relay that checks and reports every
   file operation ([SSH-FILE-TRANSFERS](SSH-FILE-TRANSFERS.md)). Refused:
   port forwarding (local and remote), agent and X11 forwarding,
   environment variables, other subsystems, and
   any channel the target opens towards the user. Each session channel is
   recorded when object storage is configured; a channel whose recording
   cannot start is refused ([SSH-RECORDINGS](SSH-RECORDINGS.md) §3). The
   command of each channel and each line entered at a terminal are
   reported before their result reaches the user; a command that cannot
   be reported does not run ([SSH-COMMANDS](SSH-COMMANDS.md)).
5. **Heartbeat**: every 5 seconds while the connection is open, the
   gateway reports it to the control plane (§6). An error reaching the
   control plane is logged and does not close the connection, until no
   heartbeat has been answered for `BASTION_SSH_CONTROLPLANE_LOSS_LIMIT`
   (default 15 minutes; `0` never closes it). Then the connection ends with
   reason `control_plane_lost`, since a termination asked for meanwhile
   could not reach the gateway.
6. **End**: when the user or the target closes the connection, when the
   connection expires (8 hours), when an administrator terminates it (§6)
   or when the gateway stops, the connection is recorded as ended with its
   reason (`client_disconnected`, `target_closed`, `expired`, `terminated`,
   `control_plane_lost`, `gateway_shutdown`, or failed with `target_unavailable`,
   `host_key_mismatch`, `jump_host_key_mismatch`, `connector_not_connected`, `connector_refused`,
   `credential_unsupported`, `target_sign_in_failed`, and for a desktop that never appeared `target_refused` or
   `target_access_denied`) and the user's control plane session is revoked.

### Telnet targets ([ADR-0074](../adr/0074-telnet-through-the-ssh-gateway.md))

An asset that offers Telnet (port 23 on the platforms Unix and Network
device, never a default) is reached through this gateway too. The gateway
signs in with the account's password at the device's prompts, then shows the
session as an SSH shell: recorded, its lines checked against command policies
(as shell lines), open to live views, sharing and termination. Only a shell
runs, one at a time.

- From an SSH client, `ssh user#account@asset` reaches the asset by Telnet
  when it offers Telnet and not SSH; an asset that offers both is reached by
  SSH.
- From the console, the terminal space lists Telnet targets beside the SSH
  ones (ticket mode `telnet`).
- Decided for the protocol `telnet`, with the action `connect`: SSH access
  policies do not open Telnet.
- The hop between the gateway and the device is clear text: put such devices
  in a zone whose site gateway or jump host sits next to them.

## 4. Later

- User certificates for sign-in.
- Pre-registered host keys and clearing them from the console.

## 5. Tests

| Criterion | Test |
|---|---|
| Commands and shells relayed with exit status and stderr; port forwarding and subsystems refused; host key asked once then compared locally; sign-in calls and session revoked at the end | `proxy.TestRelaysCommandsToTheTarget` |
| Malformed login name, wrong password, wrong code, denied target: nothing reaches the target, sessions revoked, refusal reason not shown | `proxy.TestRefusals` |
| A sign-in attempt that runs out of time still revokes its control plane session | `proxy.TestSlowAttemptStillRevokesItsSession` |
| A gateway that stops during a sign-in interrupts it and revokes its session | `proxy.TestShutdownDuringSignInRevokesTheSession` |
| Host key mismatch refuses the connection and tells the user | `proxy.TestHostKeyMismatchRefusesTheConnection` |
| A credential for another account is not used | `proxy.TestCredentialForAnotherAccountIsNotUsed` |
| Heartbeats flow, a transient error keeps the connection, a termination closes it with reason `terminated` and revokes the session | `proxy.TestTerminatedConnectionIsClosed` |
| Unanswered heartbeats beyond the limit end the connection (`control_plane_lost`); outages shorter than the limit, each followed by an answer, do not; limit values checked | `proxy.TestControlPlaneLossLimit`, `service.TestControlPlaneLossLimitConfiguration` |
| A connection the control plane no longer holds open is closed | `proxy.TestConnectionEndedElsewhereIsClosed` |
| History paged newest first, `open` filter; read by `org_admin` and `org_auditor`, terminated only by `org_admin`, invisible to other organizations; reason checked; idempotent request; heartbeat answers `terminate` to the owning instance only; one `session.terminated` event | `service.TestTerminateConnections` |
| An expired connection is closed | `proxy.TestExpiredConnectionIsClosed` |
| The listener needs mTLS and OpenBao | `service.TestSSHListenerNeedsControlPlaneAndOpenBao` |
| On the Compose stack, against a real OpenSSH server: administrator with an authenticator app, organization, asset, account, credential and policy set up through the API; command output, stderr and exit status relayed; port forwarding refused; second connection with the host key trusted on first use; wrong code and unknown account refused (CI, after the smoke test) | `e2e.TestSSHThroughTheGateway` (`scripts/ssh-e2e.sh`) |
| Key alone, key then code, wrong code then right, three wrong codes, unknown key then password, someone else's key, certificate refused, review of the sign-in, enrolment refused, denied target | `proxy.TestSignInWithAKey` |
| Menu: search, open, come back, refusal shown, second connection, termination, end of the client and of the gateway, review waited for or cancelled, expired session, refused without a terminal; the recording holds the session only | `proxy.TestMenu…` |
| Names with control characters, every terminal size, search | `proxy.TestMenuView`, `proxy.TestMenuKeys` |
| Folders opened, closed and searched, several organizations; details of a machine | `proxy.TestMenuFolders`, `proxy.TestMenuCard` |
| Keys registered, refused (private, small, duplicate, too many), used, removed by a new password or a deactivation; second factor and sign-in rules after a key; list of targets | `service.TestSSHKeys`, `sshkey.TestParse` |
| Login name syntax | `connect.TestParseLogin` |
| Only the SSH gateway; password and second factor; enrolment refused; decision allowed and refused; ambiguous and missing targets; no secret; OpenBao down; host key trusted then required; connection states owned by one gateway; audit trail without credentials | `service.TestGatewayConnections` |

## 6. Connection history and termination (EP-SSH-05)

Public API, tag `connections`; console page `/admin/sessions`
([WEB-CONSOLE](WEB-CONSOLE.md) §7):

| Operation | Permission |
|---|---|
| `GET /orgs/{orgId}/connections?limit&cursor&open` | `sessions:read` (`org_admin`, `org_auditor`) or `installation:organizations:read` |
| `GET /orgs/{orgId}/connections/{connectionId}` | same |
| `POST /orgs/{orgId}/connections/{connectionId}/terminate {reason}` | `sessions:terminate` (`org_admin`) or `installation:organizations:write` |

- **History**: newest first (connection IDs are time-ordered), keyset
  pagination; `open=true` keeps `authorized` and `active` connections.
  Each item names the user, asset and account, the gateway, the client
  address, the status and reason, the times, the gateway's last heartbeat
  and the termination request if any. Connections are never deleted.
- **Activity** (`GET /connection-activity`, same permission): the
  connections authorized over the last 1 to 31 days (`days`, default 7),
  counted per calendar day in the IANA time zone `tz` (default UTC; a
  name, never a path), with the failed ones apart and every day listed;
  the 6 most used assets, the distinct users, and the connections open
  now. Feeds the dashboard.
- **Termination** needs a reason of 1 to 500 characters without control
  characters (trimmed). It is recorded on the connection (who, when, why)
  and audited as `session.terminated`: the administrator is the actor, the
  user whose session ends is in `data.user_id`. Asking again for a
  connection already being terminated returns it unchanged (`202`); an
  ended connection answers `409 CONNECTION_ENDED`.
- **Closing**: the gateway that holds the connection learns it at its
  next heartbeat (within about 5 seconds), closes the user's and the
  target's connections, and records the end with reason `terminated`
  (`session.ended`). A heartbeat refused because the connection is no
  longer open also closes it. A gateway that cannot reach the control
  plane keeps the connection for at most
  `BASTION_SSH_CONTROLPLANE_LOSS_LIMIT` (Helm
  `sshGateway.controlPlaneLossLimit`, default 15 minutes), the product
  owner's choice on 2026-11-18: a short outage does not cut sessions, a
  long one does not leave them beyond the administrators' reach.
