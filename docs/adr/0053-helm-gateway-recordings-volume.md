# ADR-0053: On Kubernetes, an SSH gateway pod can keep its recordings volume

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0052](0052-recordings-kept-over-a-gateway-restart.md)
  (recordings not settled are kept over a restart),
  [ADR-0038](0038-view-relay-between-gateways.md) (SSH gateway replicas)

## Context

Since ADR-0052, an SSH gateway settles at start what it left in its
recordings directory: a recording waiting for object storage is uploaded
and reported, a recording cut by the stop is reported `failed`. The Helm
chart gives that directory an `emptyDir`: it survives a restart of the
container, not the replacement of the pod (an update of the chart, a
drained node, an eviction), which is the common case on Kubernetes. A pod
replaced during an outage of object storage still loses its recordings.

Settling a directory needs the same gateway name it was written under
(the control plane checks that a report comes from the connection's
gateway), and one directory per gateway (ADR-0052).

## Decision

- **An option, `sshGateway.recording.persistence`.** When enabled, the
  SSH gateway runs as a StatefulSet with a `ReadWriteOnce` volume per pod
  (`recordings-<pod>`), of the size and storage class chosen. A replaced
  pod keeps its name, which is also its gateway name
  (`BASTION_GATEWAY_INSTANCE`), and gets its volume back: it settles what
  its predecessor left.
- **Volumes are kept** when pods are removed or the StatefulSet scaled
  down (`persistentVolumeClaimRetentionPolicy: Retain`): what they hold is
  settled when a pod of that name runs again, or by an operator.
- **Pods start and stop together** (`podManagementPolicy: Parallel`) and an
  update replaces them one at a time, as the Deployment did with
  `maxUnavailable: 0`, except that a pod is stopped before its
  replacement starts: the volume can only be mounted once.
- **Off by default.** The `emptyDir` stays the default: it needs no
  storage class, and switching an installed release from a Deployment to a
  StatefulSet replaces the gateways (their open sessions end). The values
  and the recordings document say what each choice loses.
- **Proved on kind.** `scripts/ha-kind.sh` installs the chart with the
  option, kills an SSH gateway pod, and checks that its replacement has the
  same name and mounts the same bound volume. The settling itself is
  proved by the Compose drill of ADR-0052.

## Consequences

- With the option, an update of the chart or a drained node during an
  outage of object storage no longer loses recordings.
- An update of the gateways leaves, for a few seconds per pod, one replica
  fewer than with the Deployment (stop before start).
- Volumes outlive their pods: an operator who scales the gateways down for
  good removes the volumes once their recordings are settled (no
  `recording-*.bosrec*` left but `.failed` files, which they keep or move).
- A volume is tied to its zone on most clouds: a pod is scheduled where its
  volume is.

## Edition

Community: session recording and its reliability are part of the core.
