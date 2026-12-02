# ADR-0070: Manual password rotation through the SSH gateway

- Status: Accepted (2026-11-20)
- Date: 2026-11-20

## Context
P3 asks for manual rotation (Community): an administrator changes the
password of an account on its target from the console, and BastionOS keeps
the new one, without anyone seeing it. Scheduled rotation, push to other
systems and rotation through a privileged account are Premium (Secrets
Autopilot, P4). Account secrets live in OpenBao and reach the gateways
response-wrapped, once (ADR-0007, EP-SEC-03); the control plane never
reads them. Changing a password on a target can fail half way: the target
may have taken the new password while the gateway lost the connection
before it could say so.

## Decision
- **Scope.** Password accounts of SSH assets, changed by the account
  itself with `passwd` (its current password, then the new one twice).
  Keys, databases, Windows and changes made by another, privileged account
  come later (P4).
- **Who.** `secrets:write` in the organization, and an access decision that
  allows `connect` on the account now, as for a terminal: rotating signs in
  on the target, and no permission on secrets bypasses access policies.
  The decision is made again, and audited, when the gateway redeems the
  ticket.
- **Pending version.** The control plane generates the password (24
  characters by default, 16 to 64, every class, an alphabet that shells,
  `passwd` and PAM take as typed) and writes it to the account's own path
  as a new KV version. `secret_ref` still names the current one; a row of
  `account_rotations` (migration 0058) records the rotation, `pending`.
  One rotation at a time per account; while one is pending or running,
  storing or removing the secret is refused (`409 ROTATION_IN_PROGRESS`).
- **Through the web terminal's path.** The console gets a ticket of mode
  `rotate` and presents it on the gateway's WebSocket. Redeeming it marks
  the rotation `running`, once. The grant carries the current password and,
  beside it, the pending one, both wrapped, both checked by the gateway
  against the account's paths. Jump hosts, connectors, host keys, panic
  freezes and access relays (refused, like ad hoc runs) apply unchanged.
- **The gateway.** It signs in with the current password, runs
  `env LC_ALL=C LANG=C passwd` in a terminal without echo and answers its
  prompts (bounded: four answers, 64 KiB of output, one minute), then signs
  in again with the new password, through the same way and against the host
  keys it just saw. It reports `succeeded`, `failed` (the target kept the
  old password: passwd refused, or the new one is refused while the old
  still works) or `uncertain` (the new one was sent twice and the outcome is
  not known). The browser gets progress only: no terminal, no output, no
  input. Nothing is recorded: nobody types, and passwd prints no password.
  The rotation goes on if the browser leaves.
- **Outcomes.** `succeeded`: `secret_ref` names the pending version, the
  account stops following a reusable account, older versions are destroyed.
  `failed`: the pending version is destroyed. `uncertain`: the pending
  version is kept until an administrator says which password the target
  holds (`resolve` with `new` or `old`); replacing or removing the secret
  meanwhile supersedes it. Each outcome is an audit event
  (`secret.rotation.start`, `secret.rotate` with the result and the
  reason), never with a password.
- **Nobody reports.** Each control plane sweeps every minute: a rotation
  still pending once its ticket can no longer be redeemed fails (nothing
  ran); one running for 15 minutes is uncertain when a gateway took the new
  password, failed otherwise.

## Consequences
- A target never holds a password BastionOS lost: the new one is in the
  vault before the target sees it, and stays there until the outcome is
  known.
- An administrator without access to the account cannot rotate it; giving
  rotation without access is Premium's privileged-account rotation.
- passwd prompts are recognized in English (the locale is forced); a PAM
  stack that asks something else fails the rotation without changing
  anything, or leaves it uncertain if it already took the new password.
- Gateways of a previous version refuse the ticket (`GATEWAY_OUTDATED`) and
  the rotation fails at once.
