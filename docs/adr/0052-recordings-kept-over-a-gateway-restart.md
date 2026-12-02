# ADR-0052: Recordings not settled are kept over a restart of the SSH gateway

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0023](0023-session-recordings.md) (session recording),
  [ADR-0039](0039-failure-drills-and-lost-gateways.md) (lost gateways),
  [ADR-0048](0048-shared-services-lost.md) (recordings wait 15 min for
  object storage)

## Context

Since ADR-0048, a recording that object storage cannot take is retried by
the gateway for 15 minutes, and its report to the control plane likewise.
Both lived only in the gateway's memory, and the encrypted files in a
`tmpfs` (Compose). A gateway that stopped meanwhile (crash, update,
restart of the machine) lost them: the recording was never stored nor
reported, and the session looked unrecorded. A channel open when the
gateway stopped left nothing either.

## Decision

- **A recording not settled is written down.** When a channel ends, the
  gateway writes a small file next to the encrypted recording
  (`recording-….bosrec.pending`, mode 0600): the connection, its
  organization and the report (channel, encrypted data key, size, hash,
  times). It holds no secret: the data key is encrypted by OpenBao. It is
  written durably (synced, then renamed into place, then the directory
  synced), updated once the upload is settled, and removed once the
  report is recorded, together with the local copy of a stored recording
  (never before the file says it is stored). A recording the gateway gives up on is renamed
  `….bosrec.failed` and kept for an operator, as before.
- **At start, the gateway settles what it finds.** Before it takes
  connections, it reads its `BASTION_RECORDING_DIR`:
  - a pending recording resumes where it stopped: upload (with the usual
    15 minutes of patience), then report; a report the control plane
    already holds ends there;
  - an encrypted file without a pending file belongs to a channel that was
    open when the gateway stopped. Its end is missing, so it cannot be
    replayed: it is reported `failed` (from the clear metadata at the
    start of the file) and kept as `.failed` for an operator, who can still
    decrypt what it holds up to the cut;
  - an empty file (nothing ran on the channel) is removed.
  Nothing is resumed when the directory is not set: the system's
  temporary directory may hold another process's files.
- **One persistent directory per gateway.** Compose gives each SSH gateway
  a named volume of its own (`ssh-gateway-recordings`,
  `ssh-gateway-2-recordings` in `compose.ha.yaml`) instead of a `tmpfs`,
  and a stable `BASTION_GATEWAY_INSTANCE`, under which a recording left by
  a stop is reported after the restart. Two gateways must never share a
  directory: each would take the other's open recordings for cut ones.
- **Helm keeps an `emptyDir`.** It survives a restart of the gateway's
  container (a crash, an out-of-memory kill), which is now covered, but
  not the replacement of the pod. A persistent volume per pod needs a
  StatefulSet: an option since [ADR-0053](0053-helm-gateway-recordings-volume.md).

## Consequences

- A gateway killed during an outage of object storage stores and reports
  its recordings once it is back, instead of losing them.
- A session cut by a stop of the gateway shows a `failed` recording
  instead of none: the audit says something was recorded and lost.
- The recordings directory now holds encrypted session data across
  restarts: it must be on a disk the operator protects like the
  gateway's other state, and sized for an outage of object storage (each
  recording waits there until it is stored).
- On Kubernetes with the default `emptyDir`, the replacement of a pod
  still loses what its gateway had not settled (see ADR-0053).

## Edition

Community: session recording and its reliability are part of the core.
