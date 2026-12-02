# ADR-0049: Database gateway replicas, and statements that cannot be recorded

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0025](0025-command-records.md) (command records, fail
  closed), [ADR-0032](0032-postgresql-gateway.md),
  [ADR-0033](0033-mysql-gateway.md), [ADR-0039](0039-failure-drills-and-lost-gateways.md)
  (failure drills, lost gateways)

## Context

P2 asks for the same guarantees for the database gateway as for the SSH
gateway when a component is lost. Reading its code before drilling it
showed two gaps.

- **Statements ran unrecorded.** The gateway forwarded each statement to
  the server and queued its record, sent to the control plane in batches
  once a second. A batch the control plane could not take (database
  outage, control plane out of reach) was logged and dropped, and so was
  a statement that found the queue full. Statements ran on the target
  with no record. The SSH gateway does the opposite (ADR-0025): a command
  line is recorded before its output is shown, or its channel ends.
- **Ends were not retried.** The end of a database connection was tried
  once. During an outage it was lost, and the connection read `active`
  until the control plane's sweep ended it as `gateway_lost` (ADR-0039),
  16 minutes later by default, with the wrong reason.

## Decision

- **A statement is recorded before the server sees it.** For each
  statement text (PostgreSQL `Query` and `Parse`; MySQL `COM_QUERY`,
  `COM_STMT_PREPARE`, `COM_INIT_DB`), the gateway reports its record to
  the control plane and waits for the answer: three attempts in about a
  second (200 ms then 800 ms apart), as for SSH command lines. A refusal
  of the control plane (4xx) is final.
- **A statement that cannot be recorded is refused, the session goes on.**
  It is answered as a command policy's refusal is (ADR-0034), with
  `statement refused: BastionOS could not record it and runs no
  unrecorded statement; retry later`, and never reaches the server. The
  SSH gateway ends the channel instead; a database session is kept
  because its refusals already have a place in the protocol (an error in
  the statement's place, pipelined messages included), and a client can
  retry the statement once the control plane is back.
  - Cost: one round trip to the control plane per statement, on the
    internal network (a few milliseconds). A tool that sends many small
    statements feels it; we keep it, since an unrecorded statement is
    what a bastion must not allow.
- **Ends are retried.** As for the SSH gateway (ADR-0039): in the
  background, 5 s then up to 30 s apart, for 15 minutes; a refusal is
  final. A gateway that stops meanwhile loses them, and the sweep ends the
  connection as before.
- **Replicas.** The database gateway holds no state shared between
  replicas: a token from the console works on any replica, and a replica
  that is lost takes its sessions with it, as for SSH (their TCP
  connections cannot move). `compose.ha.yaml` adds `db-gateway-2`
  (PostgreSQL on `BASTION_PG2_PORT`, default 15433; MySQL on
  `BASTION_MYSQL2_PORT`, default 13307). Cancel requests (PostgreSQL) and
  `KILL` (MySQL) still reach only the replica that holds the session
  (ADR-0032, ADR-0033): Helm keeps `sessionAffinity: ClientIP`.
- **Drills.** `scripts/ha-drills.sh` starts a PostgreSQL target and adds
  two drills: a database gateway replica killed, and BastionOS's own
  database stopped while a database session is open. Results in
  [FAILURE-DRILLS](../quality/FAILURE-DRILLS.md).

## Consequences

- No statement reaches a database server through BastionOS without its
  record, as for SSH command lines.
- During an outage of BastionOS's database, an open database session
  stays open but every statement is refused until the database is back;
  new sign-ins are refused as before.
- Statements are recorded one by one instead of in batches: more
  requests to the control plane, each small.
- The end of a database connection is recorded with its real reason after
  a short outage, instead of `gateway_lost`.

## Edition

Community: high availability, command records and their tests are part of
the core.
