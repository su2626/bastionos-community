# ADR-0048: Losing OpenBao, NATS or object storage

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0039](0039-failure-drills-and-lost-gateways.md) (failure
  drills), [ADR-0007](0007-openbao.md) (OpenBao machine
  identity), [ADR-0023](0023-session-recordings.md) (session recordings)

## Context

ADR-0039 drilled the loss of a control plane, an SSH gateway and
PostgreSQL. It left out the services every replica shares besides the
database: OpenBao, NATS and object storage.

Reading the code before drilling showed two gaps.

- **Readiness.** Every service registered OpenBao (`openbao`,
  `openbao-auth`), object storage (`s3`), the control plane's recording
  key (`recording-key`) and the TCP reachability of NATS and Valkey
  (`BASTION_DEPENDENCIES`) as readiness checks. When one of them was lost,
  `/readyz` answered `503` on every replica at once. On Kubernetes the
  readiness probe then takes every pod out of its Service: the console
  answers `502` and native clients cannot reach any SSH gateway, although
  most of BastionOS works without these services. NATS and Valkey are not
  even used yet (audit events are not relayed through JetStream yet, login
  limits are per replica). A partial outage became a full one.
- **Recordings.** The SSH gateway tried to upload a recording four times
  over about 14 seconds. An object-storage outage longer than that marked
  the recording `failed` for good, although the encrypted file was still
  on the gateway's disk.

## Decision

- **Degraded checks.** A readiness check is either *required* or
  *degraded* (`health.Registry.RegisterDegraded`). A failing degraded check
  is reported like any other (`/readyz` lists it as `failed`, the
  `bastionos_readiness_check` metric drops to 0, a warning is logged), but the instance
  stays ready: `/readyz` answers `200` with the status `degraded`.
  - Degraded: `openbao`, `openbao-auth`, `s3`, `recording-key` and every
    `BASTION_DEPENDENCIES` entry (NATS, Valkey; Helm also lists S3 there).
    They are services every replica shares and only some features need.
    Another replica would not do better, so taking this one out of the
    load balancer only hides the features that still work.
  - Required, unchanged: `database` (also fails while migrations are
    pending), `internal-tls`, a gateway's link to the control plane
    (`controlplane`, `controlplane-mtls`), the links of the site connector
    and the access relay, and draining.
  - What needs a degraded service fails closed on its own, as before: a
    sign-in whose target credential cannot be unwrapped is refused, a
    channel whose recording key cannot be had is refused, a replay
    answers `RECORDING_STORAGE`. No control is weakened: only the load
    balancer's view changes.
  - The console's status panel shows `degraded` (amber) apart from
    `unavailable` (red, `not_ready`). The OpenAPI enum gains `degraded`.
  - The container's `HEALTHCHECK` (`service healthcheck`) probes the same
    `/readyz`: a degraded container stays healthy.
- **Recordings wait for object storage.** The SSH gateway makes three
  quick attempts (about 6 seconds) while the channel closes. If object
  storage still cannot be reached, it keeps the encrypted file and retries
  in the background every 30 seconds for 15 minutes (the patience of
  ADR-0039), then reports the recording: `stored` once uploaded, `failed`
  if it never was. The pending upload is logged with the file and the
  object key.
- **OpenBao at startup is unchanged.** A component that cannot log in to
  OpenBao within `BASTION_OPENBAO_STARTUP_TIMEOUT` still refuses to start
  (ADR-0007). A replica restarted during an OpenBao outage stays down;
  the replicas already running keep serving. (Superseded by
  [ADR-0057](0057-start-while-openbao-is-out-of-reach.md): a replica that
  starts while OpenBao is out of reach now starts degraded.) Once logged in, a component
  renews its token and logs in again when renewal stops, without
  restarting.
- **Drills.** `scripts/ha-drills.sh` adds three drills to
  `TestFailureDrills`: NATS stopped, object storage stopped, OpenBao
  paused (the bundled development OpenBao keeps everything in memory, so
  pausing it is how it is made unreachable without losing it). Results in
  [FAILURE-DRILLS](../quality/FAILURE-DRILLS.md). `BASTION_DRILLS` runs a
  subset.

## Consequences

- An outage of OpenBao, NATS or object storage no longer takes the
  console and every SSH gateway out of a Kubernetes Service. Monitoring
  must alert on `bastionos_readiness_check == 0` or on `/readyz` reporting
  `degraded`, not only on pods being unready.
- A recording finished during an object-storage outage shorter than 15
  minutes is stored and replayable once storage is back, instead of
  `failed`.
- A gateway that stops while uploads are pending loses them: its
  recordings directory (`BASTION_RECORDING_DIR`) is a `tmpfs` (Compose)
  or an `emptyDir` (Helm), and
  nothing is reported for those channels. The commands typed in them are
  recorded in the database all the same (ADR-0025). Keeping pending
  recordings on a persistent volume and uploading them at the next start
  is left for later.
- An error that retrying cannot fix (wrong credentials, missing bucket)
  is now reported `failed` after 15 minutes instead of 14 seconds; the
  `s3` check reports it meanwhile.

## Edition

Community: high availability and its tests are part of the core.
