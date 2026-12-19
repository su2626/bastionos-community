# ADR-0139: Rotating Windows and database account passwords

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Extends: [ADR-0070](0070-manual-password-rotation.md) (manual password
  rotation), [ADR-0077](0077-module-rotations.md) (rotations a module asks
  for), [ADR-0085](0085-ssh-key-rotation.md) (SSH keys) and
  [ADR-0086](0086-account-push.md) (account push)

## Context

Rotation changes passwords with `passwd` and keys in `authorized_keys`, over
SSH: Linux, Unix, macOS and network devices. A Windows account on an asset
that also speaks SSH was offered to the gateway, which ran `passwd` and
failed; database accounts were not rotated at all. Secrets Autopilot
(Enterprise Standard) is sold against JumpServer, whose secret changes cover
Windows and the common databases. Windows has no `passwd`, and a database
changes a password with a statement of its own dialect, over its own
protocol, which the SSH gateway does not speak.

## Decision

1. **The method follows the asset's platform.** The control plane picks it
   and hands it in the grant (`rotation.method`):
   - `passwd`: Linux, Unix, macOS, network devices (unchanged);
   - `windows`: Windows, over SSH (OpenSSH for Windows, built in since
     Windows 10 1809 and Server 2019; the asset needs the `ssh` protocol);
   - `database`: PostgreSQL, MySQL, MariaDB, SQL Server, MongoDB, made by
     the **database gateway**.
   Anything else is `409 NOT_ROTATABLE`: web interfaces, Kubernetes, Redis
   and ClickHouse (no statement changes one's own password there without
   administrator rights, and their accounts often live in configuration
   files), Oracle Database (an account signs in to a service the asset does
   not name: it needs a service on the asset first), SSH keys on Windows,
   certificate accounts.
2. **Windows.** The SSH gateway signs in as the account and runs
   `powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand …`, a
   fixed script that reads the current and the new password on standard
   input and changes them with `NetUserChangePassword` (ADSI
   `WinNT://<USERDOMAIN>/<USERNAME>`): a local account on the machine, a
   domain account on its domain, both without administrator rights. Its exit
   status says what happened: refused by the password policy
   (`password_policy`: complexity, history, minimum age), current password
   wrong (`current_password_refused`), PowerShell missing or blocked
   (`windows_shell_unavailable`). It then signs in with the new password, as
   for `passwd`; a cut connection after the script got the passwords is
   settled by which password signs in. **Push** (ADR-0086) through a
   privileged account of the asset sets a **local** account's password with
   `SetPassword`, creating the account first when asked; a domain account
   (`DOMAIN\user`, `user@domain`) is not pushed (`push_username_invalid`).
   Gateways declare `windows_rotations`; a Windows rotation is refused to one
   that does not (`GATEWAY_OUTDATED`) and left in the queue for another.
3. **Databases, by the database gateway.** It runs
   `BASTION_DB_ROTATION_WORKERS` claimers (2 by default, 0 for none) on the
   same queue (`POST /gateway/v1/rotations/claim` with `database_protocols`,
   the protocols it has an engine for). The control plane knows a database
   gateway by its mTLS identity: it hands a database rotation to a database
   gateway only, and a host rotation to an SSH gateway only, whatever the
   gateway declares. The decision is made for the user it runs
   as on the asset's database protocol, as for a client. The gateway signs
   in to the server with the current password, through the same upstream
   TLS as a session (`BASTION_DB_SERVER_TLS`, the SQL Server certificate
   pinned by ADR-0105), and changes its own password:
   | Engine | Statement |
   |---|---|
   | PostgreSQL | `ALTER ROLE CURRENT_USER PASSWORD 'SCRAM-SHA-256$…'`: the verifier is computed by the gateway, the password never reaches the server's logs |
   | MySQL, MariaDB | `ALTER USER CURRENT_USER() IDENTIFIED BY '…'`, then on MySQL `… REPLACE '…'` when the server requires the current one |
   | SQL Server | `ALTER LOGIN [<login>] WITH PASSWORD = N'…' OLD_PASSWORD = N'…'` (SQL logins; a Windows account is a Windows rotation) |
   | MongoDB | `updateUser` on the account's authentication database, which needs the `changeOwnPassword` action |
   It then signs in with the new password; when the answer to the statement
   was lost, which password signs in settles it, as for `passwd`. A server
   that refuses the statement (`statement_refused`: rights, policy) keeps
   the current password; one that refuses the current one is
   `sign_in_refused`. MySQL, MariaDB and MongoDB statements carry the new
   password itself: they are sent only over verified TLS
   (`BASTION_DB_SERVER_TLS=verify-full`, `BASTION_DB_MONGODB_SERVER_TLS=verify-full`),
   otherwise `server_tls_unverified` and nothing is changed. PostgreSQL gets
   a verifier, SQL Server's link is TLS with its certificate pinned. SQL Server rotates in the
   Enterprise build only, as its sessions do (ADR-0111).
4. **Database rotations are scheduled.** The console's **rotation** button
   stays for SSH and Windows accounts: a database account is rotated by a
   Secrets Autopilot schedule, the queue being for module rotations. Account
   push and SSH keys do not apply to databases.
5. **Nothing is recorded.** A rotation's connection has no command policies
   and no command records; passwords are never logged, and nothing the
   target answers reaches anyone, except the code of a refusal in the
   gateway's log.

## Consequences

- Secrets Autopilot schedules gain `systems` (`unix`, `windows`,
  `database`): `[unix]` for every existing schedule, so an upgrade changes
  no Windows or database password by surprise; the console ticks all three
  for a new schedule. The module API catalog gives each account's
  `platform` and filters by `platforms`.
- A Windows account rotated by BastionOS while a person is signed in keeps
  their session; services or scheduled tasks running as that account must
  read their password from BastionOS, or not be rotated.
- An application that signs in to a database with a rotated account stops
  working until it reads the new password: schedules should cover the
  accounts people use through the bastion, not service accounts.
- No migration in the core; Secrets Autopilot has migration 0003.

## Alternatives

- **WinRM** for Windows: a second remote protocol and port to open on every
  host, credentials over NTLM; OpenSSH is what JumpServer's automation uses
  too and goes through jump hosts and site connectors as SSH does.
- **SMB/SAMR password change** (`smbpasswd -r`): no Windows shell needed, but
  port 445 from the gateway and an RPC stack to maintain.
- **Rotating databases through the gateway's own protocol servers**, as the
  SQL workbench does: it would reuse the upstream code, but command policies
  and command records would see the statement holding the password.
- **Changing database passwords as an administrator** (`ALTER USER other`):
  that is account push; left for later, with an administrator account per
  server.
