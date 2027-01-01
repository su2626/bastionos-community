# ADR-0163: Recordings in an S3 bucket of the operator's, with Compose

- Status: Accepted (asked for by the product owner, 2026-12-30)
- Date: 2026-12-30
- Amends: [ADR-0023](0023-session-recordings.md) (the storage of the
  Compose stack)
- Related: [ADR-0052](0052-recordings-kept-over-a-gateway-restart.md) (files waiting for their
  upload), [ADR-0119](0119-target-address-guard.md) (addresses refused as
  targets), [ADR-0155](0155-scheduled-backups-off-the-host.md) (a copy of the
  data, not its storage)

## Context

The Compose stack stores recordings in its own SeaweedFS, whose address is
written in `compose.yaml`. Helm takes any S3 bucket. An operator who runs
Compose in a cloud wants the recordings in the bucket they already have,
not on the disk of the host, and has recordings already made.

## Decision

- `bastionos recordings storage s3|local|test|show`, in Community. No
  migration: a recording's row holds its key in the bucket, not the bucket.
- An override, `compose.external-s3.yaml`, placed last, that
  `installed_compose_files` adds when `.env` has
  `BASTION_RECORDINGS_STORAGE=s3`: it is computed again by every apply and
  upgrade. SeaweedFS is not started any more.
- The bucket's keys have files of their own
  (`.secrets/recordings_s3_*`). The bundled storage keeps its own, so both
  can be read at once while recordings are copied.
- The bucket is tested (write, read, delete, list) before anything changes.
  HTTPS only.
- Recordings are copied as they are, encrypted, by `controlplane recordings
  copy`: once while sessions go on, once after the switch. An object
  already there with the same size is skipped, so the copy can be resumed.
  Nothing is removed from the source; the operator frees the old volume.
- An upload is retried for 24 hours with such a bucket
  (`BASTION_RECORDING_UPLOAD_PATIENCE`, 15 minutes otherwise): an Internet
  link is down longer than a container restarts. An attempt lasts as long
  as its size needs at 2 Mbit/s, and objects from 64 MiB are sent in parts.
- With "everything included" the command runs on each full host, and
  `compose.ha-bundled-external-s3.yaml` stops the copy between the two
  SeaweedFS.

## Consequences

- A session in progress is still an encrypted file on the host: S3 has no
  append, and a session must not depend on the latency of the bucket.
- The gateways learn the addresses of the bucket at start, to refuse them
  as targets. If the DNS server does not answer at that moment they refuse
  every target until it does. This is kept: guessing would open the storage
  to users.
- Backups no longer hold the recordings; the restore says so when a backup
  has some and the installation uses a bucket.

## Alternatives

- **Editing `compose.yaml`**: lost at the next upgrade.
- **S3 mounted as a file system under SeaweedFS**: one more component, and
  the volume still grows.
- **Sending the recording in parts during the session**: a later
  improvement; it needs a local buffer anyway.
