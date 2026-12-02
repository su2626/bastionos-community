# ADR-0068: Each execution of a prepared statement is recorded, with its parameters

- Status: Accepted (2026-11-20; the
  level of detail of parameter values is to be confirmed by the product owner)
- Date: 2026-11-20
- Amends: [ADR-0032](0032-postgresql-gateway.md) (PostgreSQL),
  [ADR-0033](0033-mysql-gateway.md) (MySQL and MariaDB),
  [ADR-0065](0065-sqlserver-gateway.md) (SQL Server)
- Builds on: [ADR-0049](0049-database-gateway-replicas.md) (no unrecorded
  statement)

## Context

The database gateway recorded each statement once, when a client sent its
text: a PostgreSQL `Query` or `Parse`, a MySQL `COM_QUERY` or
`COM_STMT_PREPARE`, a SQL Server batch or the T-SQL of an RPC. Drivers prepare
a statement once and execute it many times (PostgreSQL `Bind`/`Execute`,
MySQL `COM_STMT_EXECUTE`, SQL Server `sp_execute` on a handle), with
different values each time. Those executions passed through unrecorded:

- an application or a person could run `DELETE FROM orders WHERE id = $1`
  ten thousand times and leave one record, without the ids;
- `sp_executesql` and `sp_prepexec` were recorded without their values;
- the performance baseline measured 13,600 statements a second through the
  gateway with a reused prepared statement, against about 600 recorded ones:
  the gap was what went unrecorded.

Command policies were not bypassed: they read the statement's text, which is
fixed when it is prepared and was checked then. MongoDB and Redis record
every command already. The gap is one of audit.

## Decision

1. **Each execution is a record**, made before the server gets it, like any
   statement (ADR-0049): the statement's text, then a comment line with the
   values, `-- parameters: $1 = 42, $2 = 'it''s'`. An execution that cannot
   be recorded is refused in its place and the connection ends (PostgreSQL,
   whose extended protocol cannot skip one message of a pipeline) or gets an
   error (MySQL, SQL Server). The gateway keeps each connection's prepared
   statements (at most 10,000) to name the text an execution runs:
   - **PostgreSQL**: each `Bind` names its statement; the unnamed one and
     named ones are followed through `Parse` and `Close` as the server
     answers them (`ParseComplete`, `CloseComplete`, an error dropping the
     rest of its pipeline), so that a `Parse` the server refuses, such as
     one reusing a name, leaves the statement it had. A `Bind` sent before
     the answers is recorded with the last `Parse` of its name, values
     masked if any statement it may be names a credential. A `Bind` larger
     than 64 MiB is recorded without its values.
   - **MySQL and MariaDB**: the statement ID comes from the server's
     `COM_STMT_PREPARE_OK`; `COM_STMT_EXECUTE` is decoded (NULL bitmap, the
     types, the binary values, values sent apart by
     `COM_STMT_SEND_LONG_DATA` shown by their size). MariaDB's bulk execution
     is recorded without its values.
   - **SQL Server**: `sp_executesql`, `sp_prepexec`, `sp_cursoropen` and
     `sp_cursorprepexec` are recorded with their T-SQL and their values;
     `sp_execute` and `sp_cursorexecute` as `EXEC sp_execute <handle>` with
     their values (the gateway does not read the server's answers, so the
     handle is not tied to its text; the `sp_prepare` or `sp_prepexec` that
     made it is in the same session's records).
   - A statement not prepared through the gateway (a statement name or ID it
     never saw) is recorded as such; on PostgreSQL, where `PREPARE` in SQL
     makes one, its values are masked, since it may name a credential.
2. **Parameter values are recorded, truncated** (default): each value up to
   256 bytes on a character boundary, binary values as hexadecimal up to 128
   bytes, the whole record up to 4 KB like any statement, marked truncated
   when cut. `BASTION_DB_RECORD_PARAMETERS=off` (Helm
   `dbGateway.recordParameters`) records how many values an execution had,
   not the values.
3. **Credentials stay out of records**: every value of a statement that
   names one (`PASSWORD`, `IDENTIFIED BY`, `SECRET`... as for statements),
   and a SQL Server value whose parameter name says so (`@password`,
   `@secret`), is recorded as `'***'` and the record is marked redacted.
4. **Policies still read the statement text**, checked when it is prepared
   or with `sp_executesql`, not the values. An execution on a SQL Server
   handle is not checked again.

## Consequences

- An execution costs what a statement costs: one call to the control plane
  and one event of the organization's audit chain. Applications that relied
  on prepared statements to go faster through the gateway are now bounded
  like the others: about 600 recorded statements a second per organization
  on the baseline machine (docs/quality/PERFORMANCE-BASELINE.md). Appending
  the commands of an organization in batches lifts that bound for all
  statements alike; it is a change of the control plane, not of this
  decision.
- Values are personal or business data: who can read session records can
  read them. `off` exists for installations that must not keep them; full
  values were not offered, because a record is not a data export.
- Truncation means a record cannot replay a large value; it says it was cut.

## Alternatives

- **Record the first execution only**: leaves the same gap for the rest.
- **Record without values**: says that a statement ran, not on what; kept as
  the `off` setting.
- **Full values**: records of arbitrary size, blobs included, in the audit
  chain; refused.
- **Sample executions**: an audit trail that misses some of them is the gap
  this decision closes.
