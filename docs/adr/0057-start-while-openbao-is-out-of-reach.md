# ADR-0057: A replica starts while OpenBao is out of reach

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Amends: [ADR-0048](0048-shared-services-lost.md) ("OpenBao at startup is
  unchanged"), [ADR-0007](0007-openbao.md) (no start without a valid
  machine identity)

## Context

ADR-0048 lets a running replica stay in service while OpenBao is out of
reach: what needs OpenBao fails closed (new sign-ins, new channels,
secrets), the rest goes on. A replica that *starts* during the outage did
not: `openbao.Setup` waited for a login for
`BASTION_OPENBAO_STARTUP_TIMEOUT` (60 s), then the process exited. On
Compose the container restarted in a loop; on Kubernetes the pod went
into `CrashLoopBackOff`, whose back-off (up to 5 minutes) kept it down
after OpenBao came back. Observed on the HA stack: with OpenBao paused,
`controlplane-2` and `ssh-gateway-2` restarted stayed `unhealthy`, logged
"openbao login did not succeed within 1m0s", and restarted again.

So an OpenBao outage during a deployment, a node drain or an autoscaling
event removed capacity that ADR-0048 meant to keep, and a
replica could not start to replace a lost one. FAILURE-DRILLS listed it
under "Not covered yet".

## Decision

- **Out of reach is not refused.** An error at login is classified
  (`openbao.Unreachable`). Out of reach: no answer (connection refused,
  DNS, a timeout), 5xx (sealed, no active node), 429. Refused: any other
  answer (4xx: wrong role or secret ID), a machine identity that cannot be
  read locally, a failed preflight check.
- **Start degraded after 15 s out of reach.** At start a service still
  logs in, and with OpenBao answering it still runs the preflight check
  and refuses to start on a missing capability or a root token (ADR-0007),
  and still waits up to `BASTION_OPENBAO_STARTUP_TIMEOUT` for an identity
  that OpenBao refuses (an AppRole secret ID being handed over). When
  OpenBao stays out of reach for 15 s in a row, each attempt bounded by
  that window, the service starts anyway, as a running replica would
  stay: the `openbao-auth` degraded check failing, `/readyz` `200
  degraded`, what needs OpenBao failing closed. It logs "openbao out of
  reach at start: starting degraded".
- **The first token is checked before any use.** The client keeps logging
  in in the background. The token it obtains is checked on a separate
  client (capabilities, mounts, root) before it is installed. A check that
  OpenBao cannot answer is retried with the next login. A check that fails
  revokes the token and stops the service with status 1 (`App.Fail`), as a
  failed start would have: the next start finds OpenBao answering and
  refuses there, with the usual message.
- **The 15 s window** is long enough for an OpenBao started with the stack
  (the Compose services wait for its health anyway) and short enough for a
  replica not to sit unready during an outage. It is a constant, not a
  setting: nothing so far needs another value.
- **Drill.** `TestFailureDrills` gains "OpenBao lost while replicas
  restart": OpenBao paused, `controlplane-2` and `ssh-gateway-2`
  restarted; both must become healthy with no restart by Docker, refuse
  sign-ins through the restarted gateway, answer the console; once OpenBao
  is unpaused, both log in, pass their preflight check, and a sign-in
  through the restarted gateway succeeds. Results in
  [FAILURE-DRILLS](../quality/FAILURE-DRILLS.md).

## Consequences

- An OpenBao outage no longer stops replicas from starting or keeps them
  in a restart loop; they serve what does not need OpenBao and recover
  without a restart once it answers.
- Nothing more is served without OpenBao than by a replica that was
  already running (ADR-0048): sign-ins, new channels and secrets still
  fail closed.
- A misconfigured permission (a policy missing a capability, a root
  token) set up *during* an outage is found at the first login after it
  instead of at start: the service then stops, after having served the
  requests that need no OpenBao meanwhile. A wrong identity that OpenBao
  answers is still found at start.
- Monitoring that relied on a crash loop to see an OpenBao outage at a
  rollout must watch `/readyz` reporting `degraded` or
  `bastionos_readiness_check{check="openbao-auth"} == 0`, as ADR-0048
  already asks.
