# ADR-0140: Account scans a premium module asks for, run by an SSH gateway

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Builds on: [ADR-0077](0077-module-rotations.md) (rotations a module asks
  for), [ADR-0075](0075-premium-modules-and-module-grants.md) (premium
  modules and the module API), [ADR-0012](0012-premium-boundary.md)

## Context

Infrastructure Discovery (premium, Enterprise Standard) finds machines;
it should also find the local accounts on them, so that an administrator
sees the privileged accounts BastionOS does not manage. Reading them means
signing in to the host with a credential the module must never see, and
doing nothing a person could not.

## Decision

1. **The module asks the core, as a member, through an account of the
   host.** `POST /module/v1/orgs/{org}/account-scans {account_id, user_id,
   reference}` (route open to Infrastructure Discovery only). The core
   refuses unless the license entitles the module now
   (`MODULE_NOT_ENTITLED`), the organization is not frozen (`FROZEN`), the
   user is an active member holding `accounts:write`
   (`USER_NOT_ALLOWED`) and the access decision allows that user to
   `connect` to the account now, from no source address (`ACCESS_DENIED`
   with its reason), as for a scheduled rotation. The asset must offer
   SSH, be of platform `linux` or `unix` and the account have a password
   or key (`NOT_SCANNABLE`); one open scan per account
   (`SCAN_IN_PROGRESS`); OpenBao is needed (`UNAVAILABLE`).
2. **A row of `account_scans`** (migration 0100) names the module and its
   `reference`, waits `pending` for a gateway, and is read back with
   `GET /module/v1/orgs/{org}/account-scans/{id}` (status, reason, the
   accounts found; never a secret).
3. **An SSH gateway claims it** with `POST
   /internal/v1/gateway/account-scans/claim` (long poll), run by
   `BASTION_SSH_ACCOUNT_SCAN_WORKERS` claimers (1 by default, 0 for none,
   at most 32). The control plane marks it `running`, checks the member
   again and decides the connection again (`Authorize`, no console
   session); the grant has mode `scan`.
4. **The gateway runs one fixed command**, `cat /etc/passwd /etc/group`,
   read-only and the same for every shell, bounded (90 s, 4 MiB, 5000
   accounts), parses it and reports on its connection (`POST
   /internal/v1/gateway/connections/{id}/account-scan`). Privileged means
   UID 0 or a member of root, sudo, wheel or admin; login, a shell other
   than nologin, false, sync, halt or shutdown; system, a UID below 1000
   other than 0. Reasons: `scan_refused`, `scan_failed`, `scan_timeout`,
   `scan_output_too_large`, `scan_nothing_found`, and those of any
   connection. Nothing is recorded as a session replay.
5. **Nobody claims it**: the sweep (background task
   `account_scan_sweep`, every minute) fails a scan pending for 10 minutes
   (`no_gateway`) or running for 5 (`interrupted`), and deletes ended
   scans after 30 days.
6. **Audit**: `accounts.scan` (module as actor, user, account, reference)
   when asked, `accounts.scan.end` with the outcome and the count; the
   access decision is audited as for any connection.
7. **Queue across organizations** as for rotations: a second policy on
   `account_scans`, enabled only by the setting that
   `bastionos_queued_account_scans` sets for its own query.
8. **The module's other needs**: the catalog route now gives each
   account's platform and is open to Infrastructure Discovery, which may
   also read accounts (`accounts:read`).

## Consequences

- A scan cannot do more than its owner and goes through the same policies
  as a person's connection; Windows and macOS hosts are not scanned.
- What the module does with the result (comparison with managed accounts,
  alerts) stays in the module (premium ADR-0014).
- Gateways need no new listener; replicas share the queue.
