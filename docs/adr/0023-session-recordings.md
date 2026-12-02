# ADR-0023: Session recordings

- Status: Accepted (2026-11-18)
- Date: 2026-11-18

## Context

EP-SSH-04 records SSH sessions so that auditors can replay them. ADR-0010
fixes the outer contract: S3 storage, envelope encryption with a Transit
data key for each recording, AES-256-GCM, no plaintext in object storage.
The threat model (T15) requires that a stolen bucket reveals nothing,
that replays are permitted and audited, and that the browser never gets
a pre-signed URL. The charter forbids inventing cryptography.

## Decision

- **Content.** Each session channel (shell or command) is one recording
  in the asciicast v2 format: a JSON header (terminal size, start time,
  command), then `"o"` events for what the terminal displayed and `"r"`
  events for size changes. **Keystrokes are not recorded**: a password
  typed without echo (sudo, a database client) never reaches the
  recording, and the commands appear in the output as the user saw them.
  Command records (EP-SSH-06) handle commands separately.
- **Encryption.** Tink's **AES-GCM-HKDF streaming AEAD** (64 KiB
  segments, HKDF-SHA256, AES-256), which is a published and reviewed
  construction. The library is `tink-go`, Apache-2.0. The stream
  authenticates each segment and its own end, so a truncated or altered
  object fails decryption. The data key is 256 bits, new for every
  recording, and obtained from OpenBao Transit
  (`datakey/plaintext/recordings`). It stays in gateway memory only for
  as long as the recording runs.
- **Key per organization.** The Transit key `recordings` is created with
  `derived=true`, and the derivation context is the organization ID. Each
  organization's data keys therefore come from a key of its own, without
  creating keys per organization. A data key only decrypts with the
  context of the organization it was made for. The control plane creates
  the key, and refuses to start recording if an existing key is not
  derived.
- **Who can do what.**
  - Gateways can obtain data keys, but cannot decrypt them.
  - Only the control plane can decrypt a data key (`decrypt/recordings`),
    and only to serve a replay to a caller with the permission.
  - The policy no longer grants the control plane `datakey/wrapped`,
    which nothing used.
- **Object.** `"BOSREC1\n"`, then the length and JSON metadata (format,
  organization, connection, channel, Transit ciphertext of the data key,
  derivation context, start time), then the ciphertext. The metadata is
  in clear text, but it is the stream's associated data. Editing it, or
  placing another recording's ciphertext under it, fails decryption. The
  object holds everything a replay needs except the right to decrypt the
  data key, so it can be restored from a backup independently of the
  database.
- **Storage.** S3 through `libs/go/platform/objectstore` (AWS SDK for
  Go v2), configured with `BASTION_S3_*`:
  - credentials come only from files;
  - TLS is required except for the development store;
  - checksums are sent only where the operation requires them, so that
    S3-compatible stores accept them.

  The bucket is the operator's. Object Lock, if enabled, gives the
  immutable retention of the charter.

## Alternatives considered

- **AES-GCM chunks of our own, or age.** A home-made chunk framing is
  exactly what the charter forbids. age is sound, but its recipients do
  not fit Transit data keys.
- **Recording keystrokes as well.** This would capture passwords typed
  without echo. Other bastions record input to reconstruct commands;
  BastionOS gets commands from the output and EP-SSH-06.
- **One Transit key per organization.** It needs key creation and
  policies per organization; a derived key gives the same separation.
- **The control plane makes data keys and passes them to gateways.** The
  plaintext key would cross a second service; letting the gateway ask
  OpenBao directly keeps it in one place.

## Consequences

- Customers who manage their own OpenBao apply the updated gateway and
  control plane policies (`controlplane openbao policy`). `openbao check`
  reports the missing `datakey/plaintext/recordings` capability.
- A recording that was never uploaded (the gateway crashed) is lost.
  Uploading in parts during the session is a later improvement.
- Replay needs OpenBao: there is no offline decryption without the
  Transit key.
