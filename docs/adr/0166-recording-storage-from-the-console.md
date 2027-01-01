# ADR-0166: The storage of recordings is chosen in the console

- Status: Accepted (asked for by the product owner, 2026-12-31)
- Date: 2026-12-31
- Completes: [ADR-0163](0163-recordings-in-your-own-bucket.md) (the same
  choice, made on the host)
- Related: [ADR-0082](0082-recording-retention.md) (retention),
  [ADR-0119](0119-target-address-guard.md) (addresses refused as targets),
  [ADR-0164](0164-deleting-an-asset-and-its-history.md) (erasure)

## Context

ADR-0163 sends the recordings to an S3 bucket with a command run as root on
the host. It restarts the gateways, must be repeated on each host, and does
nothing for Helm. The administrator of BastionOS is often not the one of the
host.

## Decision

- **A page of the console**, *Settings > Recordings*: the installation's own
  storage (`BASTION_S3_*`, bundled or set on the host), or an S3 bucket.
  Every edition. Read with `installation:system:read`, changed with
  `installation:system:write`.
- **Each recording says where it is** (`recordings.storage_id`, null for the
  installation's own storage). Changing the storage therefore moves nothing
  and breaks no replay. A bucket used once keeps its row and its keys.
- **The gateways ask the control plane** before each upload, and every
  minute, over the internal mTLS API. No restart, no session cut. When the
  control plane is silent the last answer serves; a gateway that never had
  one keeps the encrypted file and tries again, for 24 hours by default. An
  older control plane answers `404`: the installation's own storage is used.
- **The bucket is tried before it is saved**: an object is written, read back
  and deleted. A bucket that only refuses the deletion is accepted, and the
  page says that retention cannot purge it.
- **HTTPS only.** The secret key is sealed by OpenBao Transit, never
  returned, and asked for again when the address or the access key changes,
  so that it cannot be sent to another server.
- **The address joins the target guard** of the gateways, as the
  installation's own storage does: no user can reach it through BastionOS.
- **Moving the earlier recordings is a separate, explicit step.** In the
  background, by one control plane at a time: copy, compare the size and the
  SHA-256 with the database, point the recording at its new place, then
  delete the former copy with its versions. A copy that could not be deleted
  is noted, shown, and tried again by another move. A marker object first
  tells whether the two names lead to the same bucket; then nothing is
  copied or deleted.
- **Retention.** The retention container has no access to OpenBao. It marks
  the recordings kept in a chosen bucket, and the control plane purges them.

## Consequences

- Migration 0117. The application role still cannot change a recording: moves
  and purges go through functions that check the place.
- The bundled storage keeps running. The host command remains the way to stop
  it.
- The console's choice comes before the host's; the command says so.
- Gateways need a way out to the bucket chosen, as for ADR-0163.
- Two buckets that replicate each other with a delay can escape the marker:
  the documentation says not to move between them.

## Alternatives

- **Write the host's settings from the console**: the control plane would need
  rights on the host, and a restart would still cut the sessions.
- **One storage at a time, without a place per recording**: every earlier
  recording would be unreadable until copied.
- **Uploads through the control plane**: gateways would need no address or
  key, but every recording would cross it.
