# ADR-0074: Telnet targets through the SSH gateway

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0026](0026-web-terminal.md) (web terminal tickets),
  [ADR-0034](0034-command-policies.md) (command policies),
  [ADR-0040](0040-zones-and-jump-hosts.md) (jump hosts),
  [ADR-0042](0042-site-connectors.md) (site connectors),
  [ADR-0067](0067-remote-desktops-through-guacd.md) (a protocol of its own in the SSH gateway)

## Context

P3 brings Telnet, for network devices and old systems that offer nothing
else. The platforms Unix and Network device already list Telnet (port 23)
among their protocols, not among their defaults. Telnet has no encryption,
no host key, and no way of signing in other than typing a name and a
password at the prompts the device shows.

Everything a Telnet session needs once signed in, the SSH gateway already
does for SSH shells: the user's SSH client or the console's web terminal,
the recording, command records and policies read from what the terminal
shows, live views and sharing, termination, heartbeats, the routes to a
target (direct, site connector, jump host), credentials from OpenBao.

## Decision

- **In the SSH gateway.** A Telnet target is reached by the SSH gateway,
  which presents it as an SSH connection with one session channel: the
  relay, the recording, the command log and the policies, live views and
  termination are those of SSH, unchanged. Only a shell runs: a command
  (`exec`), a subsystem (SFTP) and forwarding are refused, and one session
  is open at a time (a session that ends before its shell started leaves
  the connection to the next one; the end of the shell ends the
  connection).
- **Signing in.** The gateway unwraps the account's password (a password
  account only), dials the target by the asset's route, and answers the
  prompts: a user name prompt (`login:`, `Username:`), then a password
  prompt (`Password:`); a device that asks only for a password gets it. It
  is signed in once a shell prompt shows (a line ending in `$`, `#`, `>`,
  `%` or `]`), or once the device stays quiet for 3 seconds without
  refusing. A prompt asked again, a refusal (`incorrect`, `invalid`,
  `denied`...) without a shell prompt, or no prompt within 30 seconds fails
  the connection (`target_sign_in_failed`). What the device shows before
  the password is not shown to the user; what follows (the banner, the
  prompt) is, and is recorded. The password is never echoed by the device
  and never recorded.
- **Negotiation.** The gateway sends its terminal type and window size
  (and every resize), lets the device echo and suppress go-ahead, and
  refuses every other option. A carriage return is sent as CR NUL, IAC is
  doubled; break and Ctrl-C signals become Telnet's BRK and IP.
- **Decision.** A Telnet connection is decided for the protocol `telnet`
  and needs the action `connect`: an SSH access policy does not open
  Telnet. From the web terminal, a ticket of mode `telnet` (migration
  0062: the `terminal_tickets` mode check), refused with
  `GATEWAY_OUTDATED` to a gateway that does not declare `telnet`. From an
  SSH client, `ssh user#account@asset` is decided for `telnet` when the
  asset offers Telnet and not SSH and the gateway declares `telnet`; an
  asset that offers both is reached by SSH, and by Telnet from the console.
  The grant carries `protocol: telnet`. `GET /my-targets?protocol=telnet`
  lists the console's Telnet targets.
- **Policies and records.** Lines typed at a Telnet terminal are records of
  source `terminal` on a connection of protocol `telnet`, read as shell
  lines by command policies; a policy that names `ssh` only does not apply
  to Telnet, one that names no protocol or `telnet` does. Live views and
  invitations take Telnet connections; an invitee's control is decided for
  the connection's protocol.
- **Console.** The terminal space lists Telnet targets with the SSH ones:
  a device reached by Telnet only opens Telnet, an asset reached both ways
  has a Telnet mode in its connection window.

## Consequences

- Between the gateway and the device, the session and the password cross
  the network in clear text, as with any Telnet client. Administrators
  offer Telnet only on assets that have nothing else, and put such devices
  in a zone whose site connector or jump host is next to them, so that the
  clear-text hop stays on the device's own network. Between the user and
  the gateway, the session is SSH or the console's TLS.
- No host key: nothing identifies the device. A device that answers at the
  asset's address gets the password.
- Prompts are recognized by their usual forms. A device with other prompts
  fails to sign in; per-asset prompts are not done.
- Not done: Telnet over TLS, keyboard-interactive sign-in by the user
  (the gateway always signs in with the account), commands without a
  shell, rotation of a Telnet account's password.
