# ADR-0026: Web terminal through the SSH gateway, opened with a single-use ticket

- Status: Accepted (2026-11-18)
- Date: 2026-11-18
- Amends: [ADR-0005](0005-gateway-authorization.md) (where tickets are kept)

## Context

EP-SSH-02 opens a shell on an account from the web console. ADR-0005
planned a one-time connection ticket, "stored hashed in Valkey, TTL 30 s,
bound to user session and decision", presented on the WebSocket upgrade
to the gateway. Three questions were left open: where the ticket lives,
how the browser reaches the gateway, and how the terminal is drawn under
the console's Content-Security-Policy (`style-src 'self'`, ADR-0015).

## Decision

- **Ticket.** `POST /orgs/{orgId}/terminal-tickets {account, asset}`
  gives the signed-in user (second factor complete) a ticket: the
  organization ID and 32 random bytes, base64url. Only the SHA-256 of the
  random part is stored, in the tenant table `terminal_tickets` with the
  console session, the user, the account and the client address. It is
  valid 30 seconds and used once (`UPDATE … SET used_at … WHERE used_at
  IS NULL AND expires_at > now() RETURNING`).
  - **PostgreSQL, not Valkey**: the table is under row-level security
    like every tenant table, redemption is atomic, and nothing new has to
    be configured. Tickets are rare (one per terminal opened) and expired
    ones are deleted as new ones are issued.
  - The access decision is checked when the ticket is issued, so the
    console can say at once that access is refused (not audited), and
    made again, audited, when the gateway redeems it
    (`POST /internal/v1/gateway/terminal {ticket, enforces_actions}`).
    Redemption needs the console session to be alive, with its second
    factor complete, for the same user: signing out of the console makes
    unused tickets worthless. The decision uses the client address of the
    ticket request, as the gateway only sees the console's reverse proxy.
- **Transport.** The gateway serves WebSockets (`BASTION_SSH_WEB_ADDR`,
  path `/terminal/ws`), reached through the console's own origin: nginx
  forwards `/terminal/` (Compose), the ingress routes `/terminal` (Helm).
  The console's `connect-src 'self'` is unchanged. The gateway refuses a
  WebSocket whose `Origin` is not the request's host (or one listed in
  `BASTION_SSH_WEB_ORIGINS`), so another site cannot drive a terminal with
  a user's ticket. The ticket travels in the first message, never in the
  URL, so it does not reach access logs.
  - Library: `github.com/coder/websocket` (ISC), small, no dependencies,
    origin check built in.
- **Protocol.** First text message `{"type":"start","ticket","cols","rows"}`
  within 10 seconds; binary messages carry the terminal both ways; text
  messages are control messages: `resize` from the browser, `ready`,
  `exit {status, reason}` and `error {code, message}` from the gateway.
  The gateway pings every 30 seconds, under the usual 60-second proxy
  read timeout.
- **Same controls as SSH.** A web terminal is a connection with one
  session channel (`pty-req` `xterm-256color` and `shell`): it needs the
  `connect` action, is recorded (fail closed), its command lines are
  reported (ADR-0025), it sends heartbeats, and it ends on expiry,
  termination by an administrator or gateway shutdown, with the same end
  reasons.
- **Drawing.** `@xterm/headless` emulates the terminal and React draws it
  as text runs (the replay player's renderer, `lib/screen.ts`), with the
  cursor. Keys are encoded by the console (application cursor mode,
  modifiers, function keys); characters arrive through the input event of
  a hidden field, so dead keys and input methods work. Pastes use
  bracketed paste when the program asks for it, with escape characters
  removed so that a pasted text cannot end the frame.

## Consequences

- No new service and no Valkey dependency for the terminal; tickets
  follow the tenant isolation and backups of everything else.
- The web terminal and SSH clients share one code path for recording,
  command records and termination; a gap in one is a gap in both.
- A reverse proxy in front of the console must forward WebSocket upgrades
  and keep the `Host` header with its port; otherwise the origin check
  refuses the terminal. This is documented for Compose and Helm.
- Copy uses the browser's selection on the drawn text; Ctrl+C copies when
  text is selected and is sent to the shell otherwise.
- Files in the browser (2026-11-18) use the same ticket and WebSocket. The
  ticket carries a mode (`ssh` or `sftp`), checked against the actions
  when it is issued and stored with it, so the gateway opens what the
  ticket says, not what the browser asks. For files, the gateway is the
  SFTP client of the target, through the same relay as a native SFTP
  client: checks and audit have one code path. A control plane refuses a
  files ticket to a gateway that does not declare modes, which would open
  a shell instead.
