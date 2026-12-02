# Failure drills

What a user sees when one component is lost, measured on a stack with two
control planes, two SSH gateways and two database gateways
([ADR-0039](../adr/0039-failure-drills-and-lost-gateways.md),
[ADR-0048](../adr/0048-shared-services-lost.md),
[ADR-0049](../adr/0049-database-gateway-replicas.md),
[ADR-0051](../adr/0051-compose-stack-survives-restart.md),
[ADR-0052](../adr/0052-recordings-kept-over-a-gateway-restart.md),
[ADR-0055](../adr/0055-backup-and-restore.md),
[ADR-0057](../adr/0057-start-while-openbao-is-out-of-reach.md)). These are
the statements of [ARCHITECTURE §7](../architecture/ARCHITECTURE.md#7-high-availability),
checked.

## Running them

Several replicas are the Enterprise build's
([ADR-0114](../adr/0114-one-instance-in-community.md)): the drills run the
Enterprise images of the control plane and the gateways, built by
`bastionos-premium` and tagged under the core's names
(`bastionos/<component>:dev`). With the Community images, the second
instances wait for the lease of the first, then fail.

```sh
./scripts/dev-secrets.sh
docker compose -f deploy/compose/compose.yaml \
  -f deploy/compose/compose.ha.yaml up -d --wait
./scripts/ha-drills.sh
```

- The script starts an OpenSSH target, a PostgreSQL target and shortens the delay before lost
  connections are ended to 2 minutes (`BASTION_CONNECTION_LOST_AFTER`).
- It runs `TestFailureDrills` (`services/ssh-gateway/e2e`).
- Each drill kills or stops one component while sessions are open, then
  starts it again.
- Measures are printed with the prefix `measured:`.
- It takes about ten minutes. At the end, the stack is back as it was,
  with the default delay.
- `BASTION_DRILLS` runs some drills only, by name (a Go test pattern):
  `BASTION_DRILLS='NATS|object_storage|OpenBao' ./scripts/ha-drills.sh`.

Run the drills before a release, and after any change to heartbeats,
connection state, reports to the control plane or the deployment files.

## Results

Run of 2026-11-19, on Compose, on one Linux host (Docker 29, two control
planes, two SSH gateways, PostgreSQL 17). Durations vary between runs;
the outcomes do not.

### A control plane is killed (`docker compose kill controlplane`)

| What | Measured |
|---|---|
| A session open through a gateway, command typed right after the kill | Answered in 51 ms |
| New SSH sign-in, right after the kill and 30 s later | Both succeeded, 164 ms and 92 ms |
| Console request (through nginx) | Answered in 7 ms, by the other control plane |
| The open session, after the sign-ins | Answered in 51 ms |
| Killed control plane started again | Ready 0.2 s after its start |

Users see nothing. Before ADR-0039, the console answered `502` here: nginx
had resolved the control plane's addresses once, at its start.

### An SSH gateway is killed (`docker compose kill ssh-gateway`)

| What | Measured |
|---|---|
| A session on the killed gateway | Closed for the client at once (under 1 s) |
| A session on the other gateway | Answered in 50 ms |
| New SSH sign-in on the other gateway | Succeeded in 98 ms |
| The lost connection in the console | Ended as `failed`, `gateway_lost`, 2 min 5 s after the kill (delay of 2 min; 16 min by default) |

Sessions on the lost gateway drop: their TCP connections cannot move.
Before ADR-0039, the lost connection stayed `active` in the console for
good.

### PostgreSQL is stopped (`docker compose stop postgres`, 40 s)

| What | Measured |
|---|---|
| New SSH sign-in | Refused in 4 ms (fail closed) |
| An idle open session | Still open 20 s later; its heartbeats fail and are retried |
| A command line typed in it | Output withheld; the channel closed 1.0 s after the line was typed, because the line could not be recorded (fail closed, ADR-0025, kept by the product owner on 2026-11-19). The audit drills showed that the line had run all the same; since ADR-0097 it is recorded before Enter reaches the target and never runs unrecorded |
| Control plane after PostgreSQL's start | Ready 0.2 s later |
| New SSH sign-in | Succeeded in 87 ms |
| The closed channel's recording | Stored in object storage during the outage; reported 20 s after the control plane was ready |
| The session's connection | Still `active`, reported by its gateway again |

Before ADR-0039, the recording's report was given up after about 15 s:
the file was stored but never listed nor replayable.

### A database gateway is killed (`docker compose kill db-gateway`)

Run of 2026-11-19 (ADR-0049), with a PostgreSQL client (pgx) connected to
each replica with the same token.

| What | Measured |
|---|---|
| A session on the killed replica | Failed for the client at its next statement, at once |
| A session on the other replica | Answered in 8 ms |
| New sign-in on the other replica, same token | Succeeded in 29 ms |
| The lost connection in the console | Ended as `failed`, `gateway_lost`, 2 min 56 s after the kill (delay of 2 min, checked every minute) |

### PostgreSQL is stopped while a database session is open

| What | Measured |
|---|---|
| A statement (`INSERT`) | Refused after 1.0 s (three attempts to record it), with `statement refused: BastionOS could not record it…`; never sent to the server |
| The same session once the control plane was ready again (down for 22 s) | Answers; the refused `INSERT` never ran (0 rows) |

Before ADR-0049, the statement ran and its record was dropped.

### NATS is stopped (`docker compose stop nats`)

Run of 2026-11-19 (ADR-0048).

| What | Measured |
|---|---|
| Control plane `/readyz` | `200`, `degraded`, `nats` failed: it stays in the load balancer |
| Both SSH gateways (`service healthcheck`) | Ready |
| A session open through a gateway | Answered in 51 ms |
| New SSH sign-in | Succeeded in 98 ms |
| Console request | Answered in 12 ms |
| Control plane after NATS's start | Back to `ready` within 1 s |

Nothing uses NATS yet (audit events are not relayed through JetStream
yet). Before ADR-0048, every replica answered `503` on `/readyz`: on
Kubernetes, the console and the SSH gateways would have left their
Services.

### Object storage is stopped (`docker compose stop seaweedfs`)

| What | Measured |
|---|---|
| Control plane `/readyz` | `200`, `degraded`, `s3` failed |
| Both SSH gateways | Ready |
| A session open through a gateway | Answered in 51 ms |
| New SSH sign-in | Succeeded in 197 ms |
| The recording of a channel that ended during the outage | Three quick upload attempts, then retried in the background; not reported while storage is down |
| Object storage started again | The recording was stored, and reported `stored`, 30 s later (one background attempt) |

Before ADR-0048, the recording was reported `failed` about 14 s after the
channel ended, and never replayable.

### An SSH gateway is killed with recordings not settled

[ADR-0052](../adr/0052-recordings-kept-over-a-gateway-restart.md). Object
storage is stopped; a session ends on the gateway, so its recording waits
for object storage; a second session is left open; the gateway is killed,
then object storage and the gateway are started again.

| What | Measured |
|---|---|
| The recording that waited for object storage | Uploaded and reported `stored` 30 s after the kill |
| The recording of the session open at the kill | Reported `failed` (its end is missing); the encrypted file kept on the gateway's volume for an operator |

Before ADR-0052, both were lost: the files were in a `tmpfs` and the retries
in the gateway's memory.

### OpenBao stops answering (`docker compose pause openbao`, 60 s)

OpenBao is paused, not stopped: a paused server does not answer at all,
which is harsher than one that refuses connections. A restart is part of
the last drill.

| What | Measured |
|---|---|
| Control plane `/readyz` | `200`, `degraded`, `openbao` failed |
| Both SSH gateways | Ready |
| A session open through a gateway | Answered in 51 ms, before and after the refusals below |
| New SSH sign-in | Refused after 15 s: the target's credential cannot be handed over (fail closed) |
| New channel in the open connection | Refused after 30 s: no recording key, no unrecorded channel (fail closed) |
| Console request | Answered in 14 ms |
| OpenBao answering again | New SSH sign-in succeeded at the first attempt, in 98 ms; `/readyz` back to `ready` at once |

The refusals wait for the timeouts of the requests to OpenBao (15 s for
a sign-in, 30 s for a channel), since a paused OpenBao never answers.

### Replicas restart while OpenBao does not answer (`pause openbao`, then `restart controlplane-2 ssh-gateway-2`)

Before ADR-0057, both replicas failed their start after 60 s and
restarted in a loop (on Kubernetes: `CrashLoopBackOff`).

| What | Measured |
|---|---|
| `controlplane-2` | Healthy (degraded) 23 s after its restart: 15 s out of reach, then the next health check |
| `ssh-gateway-2` | Healthy (degraded) at the same time |
| Restarts by Docker | None, 43 s after the restart |
| New SSH sign-in through the restarted gateway | Refused after 15 s (fail closed) |
| Console request | Answered in 12 ms |
| OpenBao answering again (after 64 s) | Both replicas logged in and passed their preflight check; a sign-in through the restarted gateway succeeded at the first attempt, in 211 ms; `/readyz` back to `ready` at once |

### An SSH gateway is cut off from both control planes, longer than its loss limit

`ssh-gateway-2` loses its routes to both control planes (a blackhole
route to each, in the gateway's own network namespace): users, the
target and object storage still reach it. The drills shorten the
gateways' loss limit (`BASTION_SSH_CONTROLPLANE_LOSS_LIMIT`) to 1 minute
instead of 15, and the control planes' `BASTION_CONNECTION_LOST_AFTER` to
2 minutes instead of 16: one more, as by default.

| What | Measured |
|---|---|
| `ssh-gateway-2` | Not ready 2 s after the cut (`controlplane-mtls` failed): it leaves the load balancer |
| An open session that types a command line | Channel ended in 11 s, output not shown: the command cannot be recorded (ADR-0025, fail closed) |
| An idle open session | Open until the limit, then ended by the gateway 1 min 3 s after the cut (`control_plane_lost`) |
| New SSH sign-in through the cut-off gateway | Refused in 4 ms |
| New SSH sign-in through the other gateway | Succeeded in 100 ms |
| The connection in the console | Ended by the control plane, `failed` `gateway_lost`, 2 min 44 s after the cut |
| Network back (after 2 min 44 s) | Gateway healthy 8 s later; sign-in through it succeeded 9 s later, in 223 ms |
| Recording of the idle session | Uploaded during the cut, reported `stored` 27 s after the network came back |
| The gateway's late report of the end | Changes nothing: still `failed`, `gateway_lost` |

With the defaults, the idle session is ended after 15 minutes and the
connection after 16.

### An SSH gateway is stopped with a session open (`docker compose stop ssh-gateway-2`)

[ADR-0059](../adr/0059-gateway-drain.md): the gateway drains instead of
cutting its sessions. Compose defaults: drain delay 5 s, shutdown timeout
25 s, stop grace period 40 s.

| What | Measured |
|---|---|
| `ssh-gateway-2` | Not ready 0.6 s after the stop: it leaves the load balancer |
| New SSH connection to the stopping gateway | Refused from 5.3 s after the stop (the drain delay) |
| The session open on it | Still answers (50 ms) |
| The session and its connection ended by the user, 5 s after the stop | Gateway stopped 0.3 s later, exit code 0 |
| New SSH sign-in through the other gateway | Succeeded in 92 ms |
| Stopped again with a session left open | Session ended by the gateway 30 s after the stop (drain delay plus shutdown timeout); gateway stopped at once, exit code 0, before the grace period |
| That connection in the console | `closed`, `gateway_shutdown` |
| Its recording | `stored` |

With Helm's values (drain delay 10 s, shutdown timeout 300 s, grace
period 330 s), a session has five minutes to end.

### The machine restarts (every container killed at once, then started together)

[ADR-0051](../adr/0051-compose-stack-survives-restart.md). The 14 running
containers of the stack are killed at once, as when the power goes, then
started together in no order, as Docker does at boot: the one-shot jobs
(migrations, `openbao-bootstrap`) do not run again.

| What | Measured |
|---|---|
| Control plane `/readyz` | `ready` with every check ok (OpenBao unsealed on its own) 5 s after the start |
| SSH sign-in with an account's stored password | Succeeded 5 to 29 s after the start, through both gateways |
| Console session | Kept |
| Recording made before the restart | Replayed |
| New session | Recorded and stored |

On the dev-mode OpenBao used before ADR-0051, the same drill fails: the
control plane is not ready five minutes later, since OpenBao came back
empty.

### The stack is restored from a backup into empty volumes

[ADR-0055](../adr/0055-backup-and-restore.md),
[BACKUP-RESTORE](../deployment/BACKUP-RESTORE.md). A session is recorded,
then `scripts/compose-backup.sh` backs the stack up while it runs, its
secrets encrypted with a passphrase kept in a file apart. Every
container of the stack (14) and every volume (7: PostgreSQL, OpenBao,
identities, NATS, object storage, both gateways' recordings) is removed,
as on a new machine, and `scripts/compose-restore.sh` restores the backup.

| What | Measured |
|---|---|
| Backup | 13 to 14 s while the stack ran (SeaweedFS stopped about 1 s for its copy) |
| Secrets of the backup | Encrypted (`secrets.tar.gpg`), none in clear |
| Restore with a wrong passphrase | Refused before anything was written |
| Restore | 48 to 52 s over two runs, from empty volumes to a started stack |
| Control plane `/readyz` | `ready` with every check ok as soon as the restore ended |
| SSH sign-in with an account's stored password | Succeeded through both gateways (secret from OpenBao's snapshot) |
| Console session | Kept (the drill's sign-in was in the dump) |
| Recording made before the backup | Replayed (row, object and Transit key back) |
| New session | Recorded and stored |

The restore refuses to write over data. On the running stack it stopped at
its checks ("the object storage volume is not empty") with nothing stopped
or written.

## On Kubernetes (kind, Helm chart)

`scripts/ha-kind.sh`, run by the workflow `ha-kind` of `bastionos-premium`
with the Enterprise images (on demand, weekly, and when the Enterprise
gateways or the core's version change). It creates a kind cluster
(Kubernetes 1.34), installs PostgreSQL over TLS, OpenBao (raft, Kubernetes
auth) and SeaweedFS (S3 over TLS) next to it, then the chart with two
replicas of each service and its network policies, and drills from a
probe pod through the Services. It fails if a drill does not hold.

Run of 2026-11-19 on the self-hosted runner (about 2 minutes of drills,
6 minutes with the image builds and the cluster):

| What | Measured |
|---|---|
| Start | Every service signed in to OpenBao with Kubernetes auth; preflight passed |
| A control-plane pod killed | 0 of 40 console requests failed over 20 s |
| An SSH gateway pod killed | 1 of 40 new SSH connections failed over 20 s (at most 4 allowed) |
| Its replacement (ADR-0053, since added) | Same pod name, same recordings volume, bound |
| Object storage scaled to 0 for 25 s | Every replica stayed in its Service (2/2 each); console health `degraded` |
| OpenBao scaled to 0 for 25 s | Same; once started and unsealed again, health `ready` at once, no pod restarted |
| PostgreSQL scaled to 0 | Control planes out of their Service 6 s later (health 503); back 5 s after PostgreSQL's start |
| BastionOS container restarts over the drills | 0 |

### Restore on Kubernetes, with the operators' tools

Last part of `scripts/ha-kind.sh` ([BACKUP-RESTORE](../deployment/BACKUP-RESTORE.md)):
`pg_dump`, an OpenBao raft snapshot, a copy of the bucket's volume and the
Kubernetes Secrets; then BastionOS is uninstalled, its namespace and
every volume of PostgreSQL, OpenBao and object storage are deleted, and
everything is restored.

| What | Measured |
|---|---|
| Backup | 32 s, 532 KB |
| Restore and new install | 58 s; console health `ready` |
| An account created before the backup | Signs in; a wrong password is refused |
| OpenBao | The secret of before is there; every Transit key of before is there, and a value encrypted before the backup decrypts; every replica logged in with Kubernetes auth |
| Object storage | The object of before is in the bucket |
| SSH | Banner through the gateway Service |

## Audit drills

[ADR-0097](../adr/0097-recorded-before-the-target.md). The question: can
a user act without being audited or recorded by stopping a container of
the stack? Each container of the single-node Compose stack is stopped in
turn. Before the stop, the user opens a terminal, an SFTP channel and a
PostgreSQL session; during it, they sign in over SSH and run a command,
type a command in the open terminal, upload and remove a file over SFTP,
run a statement in the open session and in a new one, and create an
asset in the console. Once the container is back, what took effect is
read on the targets themselves (the OpenSSH server's files, the
PostgreSQL server's rows, the inventory) and looked for in the audit
log. A drill fails when something took effect without its audit event,
when an SSH connection that ran something has a recording not stored,
when a chain reads as `broken`, or when an event recorded while Loki was
down never reaches it.

```sh
./scripts/dev-secrets.sh
docker compose -f deploy/compose/compose.yaml up -d --build --wait
./scripts/audit-drills.sh          # about fifteen minutes
BASTION_DRILLS='(OpenBao|Loki)' ./scripts/audit-drills.sh   # some only
```

Run of 2026-11-24, on Compose, on one Linux host (Docker 29, PostgreSQL
17, OpenSSH 10.3, Grafana Loki 3.5 as the audit export destination).
"Refused" means the user got an error and nothing happened on the target.

| Stopped | Sign-in and command | Typed in an open terminal | SFTP upload, removal | SQL, open session and new | Console change | Verdict |
|---|---|---|---|---|---|---|
| PostgreSQL (the bastion's) | Refused | Refused (Enter not passed on) | Refused, channel ended | Refused (statement not recorded, sign-in refused) | Refused (`503`) | Nothing untraced |
| Control plane | Refused | Refused (Enter not passed on) | Refused, channel ended | Refused | Refused (`502`) | Nothing untraced |
| OpenBao | Refused (no credential) | Done, audited | Done, audited | Open session: done, audited; new sign-in refused | Done, audited | Nothing untraced; checkpoints wait for OpenBao, the chain stays `ok` |
| Object storage | Done, audited | Done, audited | Done, audited | Done, audited | Done, audited | Recordings kept on the gateway's volume, stored once storage is back |
| NATS | Done, audited | Done, audited | Done, audited | Done, audited | Done, audited | Not in the path of an action |
| Valkey | Done, audited | Done, audited | Done, audited | Done, audited | Done, audited | Not in the path of an action |
| SSH gateway | Refused (no listener) | Refused (session ended) | Refused (session ended) | Done, audited | Done, audited | Recordings stored |
| guacd | Done, audited | Done, audited | Done, audited | Done, audited | Done, audited | Only remote desktops stop |
| Database gateway | Done, audited | Done, audited | Done, audited | Refused (session ended, no listener) | Done, audited | Nothing untraced |
| Web console | Done, audited | Done, audited | Done, audited | Done, audited | Refused (no console) | Nothing untraced |
| Audit retention job | Done, audited | Done, audited | Done, audited | Done, audited | Done, audited | Only purges pause |
| Recording retention job | Done, audited | Done, audited | Done, audited | Done, audited | Done, audited | Only purges pause |
| Loki (audit export) | Done, audited | Done, audited | Done, audited | Done, audited | Done, audited | The backlog grew; every event reached Loki once it was back |

Before ADR-0097, the same run found two actions done without any audit
event, with PostgreSQL or the control plane stopped: a command typed in an
open terminal ran on the target (its output was withheld and the channel
ended, but `touch` had created its file), and an SFTP upload wrote its
file on the target before its report failed.

Not exercised by these drills, by reading the code instead: remote
desktops (the recording starts before the desktop, fail closed) and
Kubernetes (each request is recorded before the cluster sees it). The
premium modules are not in the path of a connection: a stopped module
only stops its own feature. A person who is root on the bastion's host
can stop or change anything, the audit included; that is out of scope,
and the answer is the audit export to a destination that person does not
control, and the signed checkpoints' public keys kept outside.

## Not covered yet

- Nothing for now.
