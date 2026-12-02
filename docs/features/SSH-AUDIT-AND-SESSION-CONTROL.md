# SSH auditing, sharing and command control

**Availability:** default Community, no premium license required.

## Connection history
Implemented for SSH with EP-SSH-05, together with termination by an administrator: [SSH-GATEWAY](SSH-GATEWAY.md) §6.

User, group, source IP, device/session identity, asset, privileged account reference, gateway, protocol, status, failure reason, start/end and correlation ID.

## Session recording
Implemented for SSH with EP-SSH-04 (recording, encryption, storage, audited replay API): [SSH-RECORDINGS](SSH-RECORDINGS.md). The replay player is in the console. Live monitoring is implemented for SSH: [LIVE-MONITORING](LIVE-MONITORING.md) ([ADR-0036](../adr/0036-live-monitoring.md)). Sharing remains.

- Capture terminal I/O securely with playback in web UI, timestamps and search where feasible.
- Record authentication and access decisions separately from raw terminal data.
- Encrypt recordings at rest with OpenBao-backed key management and enforce immutable retention options.
- Admin live-monitoring requires special permission, reason and an audit event; stopping a session also requires permission and reason.

## Commands
Command records are implemented for SSH with EP-SSH-06: [SSH-COMMANDS](SSH-COMMANDS.md) ([ADR-0025](../adr/0025-command-records.md)). Command policies (EP-CMD-01) are implemented for SSH: [COMMAND-POLICIES](COMMAND-POLICIES.md) ([ADR-0034](../adr/0034-command-policies.md)); approval of a command by another person is left to the approval workflow (P4).

- Display commands and outcomes where technically observable.
- Policy match modes: exact, contains and regex; actions: permit, deny, alert or approval where safely supported.
- Support priorities, scope (user/group/asset/account/zone), tests and simulation before enabling.
- Log policy version, evaluation result and sanitized command fingerprint.
- Never claim absolute prevention from regex: shells, aliases, quotes, encoded payloads, TTY control codes, interactive tools and scripts can bypass naive text inspection. Gateways should use parse-aware controls where practical and rely on host-side least privilege for definitive enforcement.
- Regex patterns must have safe complexity limits to prevent ReDoS and be evaluated with a bounded engine.

## File transfers
Audit authorized SFTP/SCP uploads/downloads: user, source/destination, operation, path, byte count, status, timestamp and optional checksum subject to privacy controls. Optionally restrict upload/download and extensions/path. Do not claim visibility of encrypted tunnel traffic that bypasses gateways.

## SSH session sharing
Implemented: [SESSION-SHARING](SESSION-SHARING.md), [ADR-0037](../adr/0037-session-sharing.md).

- Per-session invite with participant authorization, expiry and revocation.
- Default observer-only, control sharing only by explicit grant.
- Clearly identify each participant and record join/leave/control handover.
- Attribute individual commands when technically possible; flag ambiguity otherwise.
- Never leak target credentials or raw private keys.

## Acceptance
1. UI lists successful and failed access attempts with correlated audit identifiers.
2. SSH session replay is available to authorized auditors only.
3. A denied command is logged and rejected where the gateway can enforce the restriction.
4. Uploaded/downloaded files through supported gateway paths are auditable.
5. Invited viewer cannot type until control is explicitly granted; all invitations can be revoked.
6. Regular-expression policies have security and bypass test suites.
