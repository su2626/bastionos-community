# ADR-0135: Clipboard, exchange drive and certificate checks for native RDP

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Builds on: [ADR-0083](0083-rdp-certificate-pinning.md) (RDP certificates
  trusted on first use), [ADR-0109](0109-native-rdp-clients.md) (native RDP
  clients)

## Context

A desktop opened in mstsc, Remmina or FreeRDP through the gateway
(ADR-0109) redirects nothing: no clipboard, no drives. Teams moving from
the comparable products expect both, provided they stay under the access
rules and in the audit like file transfers of the terminal. The target's
RDP certificate is trusted on first use (ADR-0083); a team with its own
certificate authority, or one that knows the fingerprint beforehand, wants
the first connection checked too, and a renewed certificate signed by that
authority accepted without an administrator.

## Decision

### Clipboard (text)

- The gateway's RDP server carries static virtual channels (MS-RDPBCGR
  chunking) and speaks `cliprdr` (MS-RDPECLIP) with the client: plain and
  Unicode text only, 256 KiB at most; file lists and images are refused.
- The access's `upload` right lets the client's text be pasted on the
  desktop, `download` lets the desktop's text be copied to the client.
  Without either, the channel is not used and guacd's clipboard stays off.
- Each copy is audited as a transfer (operations `paste` and `copy`, path
  `clipboard`, size and SHA-256, never the text), migration 0097.

### Exchange drive

- When the client redirects drives (`rdpdr`, MS-RDPEFS), the gateway opens
  guacd's virtual drive `BastionOS` on the desktop, backed by a folder per
  session under `BASTION_SSH_RDP_DRIVE_DIR` that guacd shares (same user).
- On the client's side the folder is the root of a redirected drive named
  `BastionOS`, otherwise `\BastionOS` on the first redirected drive.
- Every three seconds the gateway copies new or changed files that have
  stopped changing: client to desktop with `upload`, desktop to client with
  `download`. Deletions are not carried. At most 8 levels, 2000 files and
  `BASTION_SSH_RDP_DRIVE_MAX_MB` per file (256 MiB by default).
- Each copy is audited as an `upload` or `download` with its path, size and
  SHA-256; a copy the access does not allow is audited once as refused.
- The folder is removed at the end of the session, and all of them when the
  gateway starts.
- Printers, smart cards, ports and sound stay off.

### Certificate of the target

Per asset, `rdp_certificate_check` (migration 0097):

- `first_use` (default): ADR-0083, unchanged.
- `pinned`: the administrator gives the SHA-256; any other certificate is
  refused, and none given refuses every connection.
- `authority`: the chain sent by the server (the gateway reports up to 8
  certificates) must lead to the asset's certificate authority (PEM) or to
  the system's roots, for `rdp_certificate_name` or else the asset's host
  name. A renewed certificate that passes is trusted and audited
  (`rdp_certificate.renewed`).

It applies to desktops opened in the browser and in native clients.

## Consequences

- The `.rdp` file and the desktop client ask for the clipboard and drives;
  the gateway honours them only as the access allows.
- The drive is a copy, not a live file system: a file appears on the other
  side a few seconds after it was written, and stays after it is deleted.
- Tested with FreeRDP 3 against xrdp and guacd 1.6.0; not yet with mstsc
  nor against a Windows server.
- RemoteApp stays out of scope.
