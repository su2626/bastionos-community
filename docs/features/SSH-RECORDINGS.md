# SSH session recordings (EP-SSH-04)

Status: **implemented** for the SSH gateway: every session channel is
recorded, encrypted, stored in object storage and replayed through the API
to auditors, with every replay audited. The replay player of the web
console comes next. Decision:
[ADR-0023](../adr/0023-session-recordings.md), within
[ADR-0010](../adr/0010-object-storage.md) and threat T15.

**Availability:** Community. Recording is part of the core; no license is
needed.

## 1. What is recorded

- One recording per **session channel** (a shell or a command), numbered
  from 1 within the connection, in the order the user opened them.
- Content: **asciicast v2** with the terminal size, the command (empty for
  a shell), what the terminal displayed (`"o"`, stdout and stderr) and
  size changes (`"r"`). **Keystrokes are not recorded**: a password typed
  without echo never reaches the recording; commands appear as the user
  saw them.
- A channel on which nothing runs (no shell, no command, no output) leaves
  no recording.

## 2. How it is protected

| Step | Where | What |
|---|---|---|
| Key | gateway | A new 256-bit data key for each recording, from OpenBao Transit `datakey/plaintext/recordings`, derived for the organization (`derived=true`, context = organization ID). The plaintext key stays in gateway memory while the recording runs; the gateway cannot decrypt a data key afterwards |
| Encryption | gateway | Tink AES-GCM-HKDF streaming AEAD, 64 KiB segments. The object starts with `BOSREC1\n` and clear-text metadata (organization, connection, channel, data key ciphertext, start time), which is the stream's associated data |
| While the session runs | gateway | Ciphertext only, in `BASTION_RECORDING_DIR` (a volume per gateway in Compose; in Helm an `emptyDir`, or a persistent volume per pod with `sshGateway.recording.persistence`, ADR-0053). What is not settled there is settled when the gateway starts again (ADR-0052) |
| Storage | object storage | `recordings/<org>/<connection>/<channel>.bosrec` under `BASTION_S3_PREFIX`, or in the bucket chosen in the console ([RECORDING-STORAGE](../deployment/RECORDING-STORAGE.md)): the gateway asks the control plane before each upload, and the recording says where it is (ADR-0166). Never plaintext; the bucket and its retention (Object Lock) are the operator's |
| Report | control plane | Size, SHA-256 and data key ciphertext of the object, in table `recordings` |
| Replay | control plane | Decrypts the data key (`decrypt/recordings`), checks the object against its row and streams the asciicast |

Altering, truncating, replacing or swapping an object fails the replay
(`409 RECORDING_CORRUPT`): the metadata must match the row, and the stream
authenticates each segment and its end.

## 3. Fail closed

With object storage configured, **no session runs unrecorded**:

- A channel whose recording cannot start (OpenBao does not hand out a data
  key, the temporary file cannot be created) is refused, and the user sees
  "Session recording is unavailable".
- A write error ends the channel: what the target sends is recorded before
  it is passed on to the user.
- When the channel ends, the gateway uploads the object (4 attempts). If
  the upload fails, the encrypted file is kept in `BASTION_RECORDING_DIR`,
  the error is logged, and the recording is reported as `failed`.
- The report to the control plane is retried 5 times; if it still fails,
  the full report (no secret: the data key is encrypted) is logged so
  that an operator can restore the row.
- A gateway that crashes loses the recordings of its open channels
  (uploading in parts during the session is a later improvement).

`BASTION_SESSION_RECORDING=required` (the default in Compose and Helm)
makes the gateway refuse to start without object storage. With `auto`, a
gateway without `BASTION_S3_BUCKET` runs sessions unrecorded and says so in
its log at startup.

## 4. Configuration

| Setting | Component | Meaning |
|---|---|---|
| `BASTION_S3_BUCKET` | control plane, SSH gateway | Bucket of the recordings; empty = no recording |
| `BASTION_S3_ENDPOINT` | both | Base URL of an S3-compatible store; empty = AWS S3 |
| `BASTION_S3_REGION` | both | Default `us-east-1` |
| `BASTION_S3_PREFIX` | both | Key prefix (optional) |
| `BASTION_S3_PATH_STYLE` | both | Path-style requests, default `true` |
| `BASTION_S3_ACCESS_KEY_FILE`, `BASTION_S3_SECRET_KEY_FILE` | both | Credentials, from files only |
| `BASTION_S3_CA_FILE` | both | PEM CA bundle of the store |
| `BASTION_S3_ALLOW_HTTP` | both | Plain HTTP, for the development store only |
| `BASTION_S3_CREATE_BUCKET` | control plane | Creates the bucket (development store) |
| `BASTION_SESSION_RECORDING` | SSH gateway | `auto` (default) or `required` |
| `BASTION_RECORDING_DIR` | SSH gateway | Encrypted files while sessions run; default the system temporary directory |
| `BASTION_RECORDING_UPLOAD_PATIENCE` | gateways | How long an upload the bucket cannot take is retried before the recording is reported failed; default `24h` |

Compose: the bundled SeaweedFS, or your own bucket with `bastionos
recordings storage s3`
([RECORDING-STORAGE](../deployment/RECORDING-STORAGE.md)).

Helm: `externalServices.s3` (bucket, endpoint, region, prefix, path style,
`caSecret`, `credentialsSecret`) and `sshGateway.recording` (`required`,
default `true`; `sizeLimit` of the `emptyDir`; `persistence` for a
persistent volume per pod, the gateway then running as a StatefulSet). The chart refuses to
render an SSH listener without a bucket while `required` is true.

OpenBao: the gateway policy needs `datakey/plaintext/recordings` on the
Transit mount, the control plane `keys/recordings` (to create the derived
key) and `decrypt/recordings`. `controlplane openbao policy` prints them;
`openbao check` reports what is missing. With a bucket configured, the
control plane creates the key at startup; its `recording-key` readiness
check fails until the key exists. An existing key that is not derived is
a configuration error: it is logged and the check stays failed until an
operator replaces the key.

## 5. API

| Operation | Result |
|---|---|
| `GET /api/v1/orgs/{org}/connections/{id}/recordings` | `200 {items: [{id, connection_id, channel, status, size_bytes, started_at, ended_at}]}` by channel; `status` is `stored` or `failed` |
| `GET /api/v1/orgs/{org}/connections/{id}/recordings/{channel}` | `200 application/x-asciicast`, `Cache-Control: no-store`; `404` (no such recording), `409 RECORDING_UNAVAILABLE` (upload failed, or storage not configured), `409 RECORDING_CORRUPT`, `503 UNAVAILABLE` (object storage or OpenBao did not answer) |
| `POST /internal/v1/gateway/connections/{id}/recordings {org_id, channel, failed?, key_ciphertext, size, sha256?, started_at, ended_at}` | Gateway only, the instance that holds the connection: `204`; `400` malformed report; `409 CONNECTION_STATE` (nothing relayed yet, or the channel was already reported) |

- Permission `recordings:read`, held by `org_admin` and `org_auditor`
  (installation equivalent: `installation:audit:read`). Other
  organizations get `404`.
- Every replay attempt is audited as `recording.replayed` **before**
  anything is read: the viewer is the actor, `data.user_id` the user of
  the session, with `channel` and `recording_id`.
- A damaged object detected after the status line was sent cuts the
  connection, so that a response that ends normally is always the whole
  recording.
- Video export (Enterprise Ultimate, Compliance Center, ADR-0136): with
  `recordings:export`, a stored channel can be asked as an MP4 from the
  recordings page; the module reads the recording through the module API
  (each read audited as `recording.exported`), keeps the video encrypted
  7 days, and every download is audited.

## 6. Tests

| Criterion | Test |
|---|---|
| Format: roundtrip, characters split across writes, tampering, truncation, other objects refused | `recording.Test*` |
| Object store against SeaweedFS (CI) | `objectstore.TestStore` |
| Derived Transit key per organization; the gateway cannot decrypt | `vault.TestOpenBaoRecordingKeys` (`scripts/openbao-integration.sh`) |
| Commands and shells recorded with size, command, output and resizes; idle channel not recorded; uploaded files removed | `proxy.TestRecordsSessionChannels` |
| No data key: the channel is refused with a message | `proxy.TestChannelRefusedWithoutRecording` |
| Upload fails: 4 attempts, `failed` report, encrypted file kept | `proxy.TestFailedUploadKeepsTheFile` |
| A report the control plane does not take is retried | `proxy.TestRecordingReportIsRetried` |
| Channels opened at once get distinct numbers and objects | `proxy.TestConcurrentChannelsHaveDistinctNumbers` |
| A recording write error ends the channel before output reaches the user | `proxy.TestRecordingErrorEndsTheChannel` |
| Reports checked and owned by the gateway; list and replay permissions; unavailable, corrupt (truncated, flipped, swapped, same size, missing) and storage errors; replays audited | `service.TestSessionRecordings` |
| On the Compose stack against OpenSSH, OpenBao and SeaweedFS: a terminated session's recording is stored and replayed with its output | `e2e.TestSSHThroughTheGateway` |

The web console replays recordings for auditors
([WEB-CONSOLE](WEB-CONSOLE.md) §7): a recording is downloaded only on an
explicit click, since each download is audited.

## 7. Later

- Upload in parts during long sessions; a durable queue of pending reports; retention and deletion jobs (purge by age: ADR-0082; erased with a deleted asset: ADR-0164).
- Session sharing shows the same copy to an invitee: [SESSION-SHARING](SESSION-SHARING.md). Live monitoring shows a copy of the recording: [LIVE-MONITORING](LIVE-MONITORING.md).
- Search in recordings: done in 1.5.9, see [RECORDING-SEARCH](RECORDING-SEARCH.md).
