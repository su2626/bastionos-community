# SSH file transfers (EP-SSH-03)

Status: **implemented** for the SSH gateway: SFTP is relayed with the
`download` and `upload` actions of the connection, every file operation is
checked and audited one by one, and the console lists them per
connection. Decision: [ADR-0024](../adr/0024-policy-actions.md), within
[ADR-0005](../adr/0005-gateway-authorization.md).

**Availability:** Community. File transfers and their audit are part of
the core; no license is needed.

## 1. Who may transfer

The decision of the connection carries its actions
([ACCESS-POLICIES](ACCESS-POLICIES.md) §2):

| Actions | Shell and commands | SFTP |
|---|---|---|
| `connect` | yes | refused |
| `download` | refused | read files, list directories |
| `upload` | refused | write, remove, rename, create directories, change attributes, list directories |
| `download` + `upload` | refused | all of the above |

The gateway accepts the `sftp` subsystem only when the decision has
`download` or `upload`, and only as the first thing a session channel
runs. Any other subsystem is refused. Each SFTP channel is a separate
numbered channel of the connection, like the shells and commands.

The web console's file browser (mode SFTP of the terminal space,
[SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md) §3) goes through the same relay:
the gateway is then the SFTP client, and everything below applies to it
alike.

Legacy SCP (`scp -O`) runs as a command: it needs `connect` and is not
audited per file. OpenSSH 9.0 and later use SFTP for `scp`.

## 2. How each request is checked

The gateway reads every SFTP v3 packet in both directions (OpenSSH's
`sftp-server` and every common client speak v3). Nothing the client sends
reaches the target before it is checked; a refused request never reaches
the target and is answered by the gateway.

| Request | Needs | Reported as |
|---|---|---|
| `OPEN` for reading only | `download` | `download` when closed, with bytes read |
| `OPEN` with a write, append, create, truncate or exclusive flag | `upload` | `upload` when closed, with bytes written; a file opened for reading too and read is also reported as a `download` with the bytes read (each direction counted on its own) |
| `OPEN` for reading and writing, without `download` | `upload` | `upload`; the handle is write only, its reads are refused |
| `REMOVE`, `MKDIR`, `RMDIR`, `SETSTAT`, `FSETSTAT`, `lsetstat@openssh.com` | `upload` | `remove`, `mkdir`, `rmdir`, `setstat` |
| `RENAME`, `posix-rename@openssh.com` | `upload` | `rename`, with the new name |
| `SYMLINK`, `hardlink@openssh.com` | `upload` | `symlink`, `link`, with what the link points to |
| `OPENDIR`, `READDIR`, `STAT`, `LSTAT`, `FSTAT`, `REALPATH`, `READLINK`, read-only extensions (`statvfs`, `limits`, `expand-path`, `home-directory`, `users-groups-by-id`) | `download` or `upload` | not reported |
| `READ`, `WRITE`, `CLOSE`, `fsync@openssh.com` on a handle | the handle's mode | counted on the file |
| Any other request or extension | | refused (`OP_UNSUPPORTED`) |

- A refused operation is answered `PERMISSION_DENIED` ("Permission denied
  by BastionOS") and reported with the outcome `denied`.
- Only handles the target gave through this channel can be used; others
  are answered `FAILURE`.
- Limits: packets up to 1 MiB, 4,096 requests waiting for an answer,
  1,024 files and directories open at once, paths up to 4,096 bytes.
  Beyond them a request is answered `FAILURE`; a larger packet or a
  channel that does not start with `INIT` ends the channel.

Paths are reported as the client sent them, cleaned (`a/../b` becomes
`b`); a relative path is relative to the account's home directory. For
`SYMLINK`, the path is the link and the target path what it points to,
in the order OpenSSH uses (the reverse of the SFTP draft).

## 3. Audit, fail closed

- **Before the target**: each file operation (an open to read or to
  write, a removal, a rename, a link, a directory, attributes) is
  reported as `started` before its request reaches the target
  ([ADR-0097](../adr/0097-recorded-before-the-target.md)). If the report
  fails, the request is not forwarded and the channel ends: nothing is
  read, written or changed on the target unaudited.
- **Synchronous end**: the operation's end is reported, with the same ID,
  before the user sees its answer (3 attempts, 200 ms then 800 ms apart).
  It completes the `started` record (outcome, bytes, end), once. If it
  fails, the channel ends. A record left `started` is an operation whose
  end never came: the gateway was lost meanwhile.
- **Interrupted**: a file still open when the channel ends (the user
  quits, the connection is terminated or expires) is reported as
  `interrupted` with the bytes moved so far. So is a reported request that
  had no answer yet (an open, a removal, a rename...): the target may
  have done it.
- **Stored**: each operation is a row of `file_transfers`
  ([DATABASE-SCHEMA](DATABASE-SCHEMA.md)) with an ID the
  gateway chooses, so a retried report is stored once, and an audit event
  `bastionos.audit.transfer.file/v1` ([API-AND-EVENTS](../architecture/API-AND-EVENTS.md)).
  A gateway can report only for the connections it holds.
- **Copies between two assets** ([SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md)):
  a download on one connection and an upload on the other. The audit events
  of both carry the same `copy_id`, and each the other side
  (`copy_connection_id`, `copy_asset`, `copy_path`), left out when that
  connection belongs to another organization.
- **Not recorded as a screen**: an SFTP channel has no terminal; it leaves
  no asciicast recording ([SSH-RECORDINGS](SSH-RECORDINGS.md)). The
  content of the files is not kept.

Outcomes: `ok`; `failed` (the target refused or failed it); `denied` (the
actions did not allow it; the target never saw it); `interrupted`.

## 4. Reading the operations

- API: `GET /orgs/{orgId}/connections/{connectionId}/transfers`, in the
  order the operations started, 100 per page (up to 500). Needs
  `sessions:read` (`org_admin`, `org_auditor`) or
  `installation:organizations:read`.
- Console: **files** next to a connection on the connections page
  ([WEB-CONSOLE](WEB-CONSOLE.md) §7).

## 5. Limits

- A user with `connect` can still move files through the shell (`cat`,
  `base64`, `scp -O`); these are in the session recording, not here.
  `download` and `upload` restrict SFTP; they are not a data-loss
  prevention boundary for users who also have a shell (ADR-0024).
- Files are not scanned, and no size or type limit applies yet.

## 6. Tests

| Criterion | Test |
|---|---|
| Uploads, downloads, renames, removals relayed and reported with bytes and outcomes, before the answer | `proxy.TestSFTPTransfersAreRelayedAndReported` |
| What the actions do not allow is refused locally and reported `denied`; the target never sees it; unknown requests refused | `proxy.TestSFTPRefusesWhatTheActionsDoNotAllow` |
| Open flags: write flags need `upload`; read-write without `download` is write only | `proxy.TestSFTPOpenFlags` |
| A report that fails ends the channel | `proxy.TestSFTPReportFailureEndsTheChannel` |
| A file open when the channel ends is reported `interrupted` | `proxy.TestSFTPInterruptedTransfer` |
| Stored once per ID, only by the connection's gateway, listed by page, permissions, audit event | `service.TestFileTransfers` |
| Against OpenSSH: upload and download through the gateway, listed by the API; a deny of `upload` refuses writes and lists them `denied` | `e2e.TestSSHThroughTheGateway` |
| Console: link for `sessions:read`, list with outcomes, pages, empty state | `Transfers.test.tsx` |
