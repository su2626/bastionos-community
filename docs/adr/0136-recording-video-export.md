# ADR-0136: Video exports of recordings, through Compliance Center

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Builds on: [ADR-0023](0023-session-recordings.md) (recordings),
  [ADR-0069](0069-supervision-scopes.md) (whose sessions a member oversees),
  [ADR-0075](0075-premium-modules-and-module-grants.md) (premium modules),
  [ADR-0079](0079-module-recertification-and-evidence.md) (Compliance
  Center through the module API); premium ADR-0014 (how the video is made)

## Context

A recording is replayed in the console, nowhere else. An auditor, a
lawyer or an insurer asks for "the video" of an incident: a file they
play with any player, without an account on the bastion. Today that means
filming the screen by hand, with no proof of what was filmed.

A video is a copy that leaves the bastion: it must be a right of its
own, given on purpose, and every step must be in the audit chain.

## Decision

1. **A right of its own.** `recordings:export` lets a member ask a video
   of a recording they may replay. It implies `recordings:read` (which
   implies `sessions:read`); `NormalizePermissions` now follows implied
   rights transitively. Held by `org_admin`, assignable to custom roles.
   Compliance Center is granted it among its module permissions.
2. **Made by Compliance Center** (Enterprise Ultimate). The core does not
   render video. The console's calls to `/orgs/{org}/recording-exports`
   (list, create, get, delete, content) are forwarded to the module with
   the caller; the video is streamed back (`Registry.Stream`, up to one
   hour) with `Content-Disposition: attachment`, `X-Content-SHA256` and
   `nosniff`.
3. **Oversight scope.** A member sees, asks and downloads only the
   exports of sessions whose user they oversee (ADR-0069): others answer
   `404`, as for a replay.
4. **Module API.** `GET /module/v1/orgs/{org}/recordings/{connection}`
   gives the session (user, account, asset, protocol, times) and its
   channels; `GET …/recordings/{connection}/{channel}?user=&export=`
   streams the decrypted recording. Both name the member who asked
   (`user`): they answer only if that member is active, not external,
   holds `recordings:export` and oversees the connection's user, and if
   the module is entitled. A corrupt recording aborts the stream.
5. **Audit.** Each read by the module is audited by the core as
   `bastionos.audit.recording.exported/v1` (actor: the member; data:
   connection, channel, module, `recording_export_id`), in addition to
   the module's own events (requested, ready with the SHA-256 of the
   file, downloaded, deleted, failed).
6. **Console.** A "video" button per stored channel on the recordings
   page, for holders of the right when Compliance Center is entitled,
   with "shorten pauses to 3 s"; a "Videos" tab in Compliance (the only
   tab for a member who holds the right without `compliance:read`).
   Module secrets (`/secrets/{name}`) are opened to Compliance Center for
   the key that encrypts the videos. No migration in the core.

## Consequences

- A video holds what the recording holds; it is kept 7 days by default
  by the module, encrypted, and every download is audited.
- Community and the other Enterprise editions keep replay only.
