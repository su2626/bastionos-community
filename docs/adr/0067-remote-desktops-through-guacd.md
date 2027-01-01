# ADR-0067: Remote desktops through guacd, in the SSH gateway

- Status: Accepted (2026-11-20);
  certificates amended by [ADR-0083](0083-rdp-certificate-pinning.md)
- Date: 2026-11-20
- Amends: [ADR-0014](0014-graphical-protocols.md) (RDP/VNC through guacd)
- Builds on: [ADR-0023](0023-session-recordings.md) (recordings),
  [ADR-0042](0042-site-connectors.md) (site connectors),
  [ADR-0052](0052-recordings-kept-over-a-gateway-restart.md) (recordings over restarts)

## Context

P3 brings RDP (Windows) and VNC (Linux, macOS) desktops to the console.
ADR-0014 chose Apache Guacamole's guacd, unmodified, beside a gateway of ours,
and planned a separate `graphical-gateway` service. Since then the SSH gateway
gained everything such a service needs: the console's web terminal behind
`/terminal/ws` with single-use tickets, the routes to targets (direct, site
connector, jump host), credentials from OpenBao, heartbeats, termination,
encrypted recordings kept over restarts, replicas and draining. A second
service would repeat all of it.

guacd speaks the Guacamole protocol: text instructions `<len>.<opcode>,<len>.<arg>...;`
on a TCP connection, starting with `select`, `args` and `connect`, where the
connection's parameters (host, port, user, password, and many switches: drive
redirection, printing, audio, SFTP, its own recording...) are given. It has no
authentication of its own: whoever reaches it may connect anywhere it can
reach, with any parameter. Apache's JavaScript client, guacamole-common-js,
draws the desktop on canvases and sends the keys and the mouse.

## Decision

- **Tickets.** The web terminal's tickets take two more modes, `rdp` and
  `vnc` (migration: the `terminal_tickets` mode check). A desktop ticket is
  decided for its protocol (`rdp` or `vnc`, so an SSH policy does not open a
  desktop) and needs the action `connect`; the asset must offer the protocol
  (built-in platforms: port 3389 for RDP, 5900 for VNC). `GET /my-targets`
  takes `protocol=rdp|vnc` for the console's Remote desktops page.
- **In the SSH gateway.** Desktops are served by the SSH gateway's web
  terminal: same WebSocket, same start message (with `width`, `height` and
  `dpi`), same control messages (`ready`, `exit`, `error`). Binary messages
  carry Guacamole instructions both ways. The gateway declares `desktops` to
  the control plane when it has a guacd; a desktop ticket is refused to one
  that does not (`GATEWAY_OUTDATED`), and the gateway ends a desktop as
  `desktops_unavailable` when guacd cannot be reached.
- **guacd beside each gateway, on its loopback only.** `BASTION_SSH_GUACD_ADDR`
  must be a loopback address (the gateway refuses to start otherwise) and needs
  the web terminal. Compose runs guacd in the gateway's network namespace
  (`network_mode: service:ssh-gateway`); Helm runs it as a sidecar of each
  gateway pod (`sshGateway.desktops`, on by default). The image is Apache's
  official `guacamole/guacd:1.6.0`, pinned by digest, read-only, without
  capabilities, as a non-root user, instead of an image of ours built from
  sources (ADR-0014): it is the one Apache publishes and signs off, and
  rebuilding FreeRDP brings nothing a pin does not.
- **guacd dials no target.** The gateway reaches the desktop itself, by the
  asset's route (direct, connector or jump host, as for SSH), and opens a
  one-shot forward on `127.0.0.1:<random>` that accepts one connection within
  30 s; guacd is given that address. Nothing but the gateway can ask guacd to
  connect, and guacd cannot reach anything the access did not open.
- **The gateway signs guacd in.** It sends `select`, reads `args`, and answers
  every parameter guacd asks for from an allowlist, empty for the rest: host
  and port of the forward, the account's user and password (from OpenBao,
  never sent to the browser, never recorded), the size. For RDP, a user
  `DOMAIN\user` is split into domain and user, `security=any`, and the
  server's certificate is not checked (`ignore-cert`): guacd sees it through
  the forward, and RDP servers mostly present certificates they made
  themselves. Off: drive and file transfers, printing, audio, microphone,
  SFTP, guacd's own recording, Wake-on-LAN, VNC reverse connections. The
  clipboard follows the actions: to the desktop is `upload`
  (`disable-paste` otherwise), back to the browser is `download`
  (`disable-copy` otherwise). Only password accounts can open a desktop.
- **The relay filters both ways.** From the browser pass only `mouse`,
  `key`, `touch` (numeric arguments), `sync`, `nop`, `disconnect`, `size`
  (64 to 8192 pixels each way) and `ack`; `clipboard`, `blob` and `end` pass
  with `upload`, 16 streams open at most. Anything else, or an instruction
  that does not parse within the limits (32 KiB, 32 elements), ends the
  desktop as `client_protocol_error`. From guacd, `file` and `pipe` streams,
  and `clipboard` without `download`, are held back and refused to guacd
  (`ack` with status 0x0303), their `blob` and `end` dropped.
- **Recorded like every session.** The gateway records what it sends to the
  browser, before sending it, as the `o` events of an encrypted asciicast
  recording whose header says `bastion_kind: "guacamole"` and the size in
  pixels: the console replays it with guacamole-common-js's `SessionRecording`.
  A recording that cannot be written ends the desktop (`recording_failed`).
  Keys typed are not in the recording; guacd draws what they do. The
  position of the pointer is added (30/12/2026): guacd does not send it to
  the user who moves it, and a replay kept its pointer in a corner.
- **Limits, said plainly.** Command policies do not apply to a desktop: it
  has no command lines. A desktop has no live view and cannot be shared yet;
  an administrator ends it by termination like any session. File transfers to
  and from desktops are not offered.
- **The console** lists the RDP and VNC accounts the user may connect to
  (Remote desktops, in the workspace) and opens each in a tab of its own:
  state, Ctrl+Alt+Del, clipboard per the actions, full screen, reconnect.
  Keys go to the desktop only while it has the focus. guacamole-common-js
  1.6.0 is vendored unmodified from Apache's signed source release (the
  modules concatenated as its build does, plus an ES export), with its
  LICENSE and NOTICE: the npm package of that name is not Apache's. The
  Content Security Policy is unchanged.

## Alternatives considered

- **A separate graphical gateway (ADR-0014).** Repeats tickets, routes,
  credentials, heartbeats, recording and draining for no isolation gain:
  guacd is in its own container either way.
- **guacd on the Compose network or a cluster service.** Any container or pod
  that reaches it could connect anywhere guacd reaches, with any parameter.
- **guacd's own recording.** Written in clear by guacd to a directory, not
  through the gateway's encryption and upload; what the browser is sent is
  the same instructions.
- **Verifying RDP certificates.** Would refuse most Windows servers until
  each certificate is pinned; to be offered per asset later.

## Consequences

- A gateway with desktops needs guacd's memory and CPU (requests 100m and
  128 Mi by default, limit 1 Gi); one guacd serves the gateway's desktops.
- In Compose, guacd and the gateway share one network namespace: recreating
  the gateway restarts guacd, but a gateway that restarts by itself leaves
  guacd outside its new namespace until `docker compose up -d`. In Kubernetes
  the pod shares one namespace and the problem does not arise.
- Tested against a real guacd 1.6.0 with a VNC server speaking RFB 3.8 and
  VNC authentication (password injected, keys delivered, recording checked);
  RDP is tested up to guacd's parameters, not against a Windows server.
