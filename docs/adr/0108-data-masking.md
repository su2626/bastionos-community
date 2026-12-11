# ADR-0108: Masking sensitive columns in the SQL workbench

- Status: Accepted (2026-11-29)
- Date: 2026-11-29
- Builds on: [ADR-0034](0034-command-policies.md) (command policies),
  [ADR-0092](0092-workbench-graphical-mode.md) (graphical mode),
  [ADR-0093](0093-workbench-exports.md) (exports),
  [ADR-0098](0098-community-core-and-enterprise-build.md) (editions)

## Context

Support staff, developers and contractors often need a production database
to answer a question, but not the card numbers, e-mail addresses or phone
numbers it holds. JumpServer masks such columns in its web database client
by rules; BastionOS showed every value to whoever could connect. The
database's own tools (views, column privileges, PostgreSQL's
`anon` extension, SQL Server's Dynamic Data Masking) need a DBA on each
server and differ per engine.

## Decision

1. **Masking policies**, modeled on command policies: name, description,
   status, priority (1 to 1000, lowest first, then name), column patterns
   (1 to 50, matched against result column names regardless of case, `*`
   any run, `?` one character, never wildcards only), a method, protocols
   (`postgresql`, `mysql` with MariaDB and ClickHouse, `sqlserver`,
   `oracle`; none for all), subjects (users and groups; none for every
   member) and targets (nodes, assets, accounts; none for every database
   account). Migration 0080. A disabled group still masks. Managed with
   `policies:read` and `policies:write`, under **Access control → Data
   masking**. The first policy, by priority, that names a column masks it.
2. **Methods**: `redact` (`******`), `partial` (keeps `keep_start` and
   `keep_end` characters, never more than a third of the value on each
   side; a value under three characters is redacted), `email`
   (`j***@example.com`, anything else redacted), `hash` (16 hexadecimal
   digits of SHA-256 salted with the policy ID, so equal values stay
   comparable). NULL stays NULL.
3. **Where**: the control plane hands the policies that apply to a
   connection over with its grant (`masking_policies`), and the database
   gateway masks the values in the SQL workbench before they leave it: in
   results (command line and graphical mode), and in exports (a table or a
   schema as SQL or CSV, a query's rows). A value is masked before it is
   clipped. Columns masked are named in the result (`masked`) and marked
   in the grid.
4. **Renamed and computed columns**: the gateway reads the query's output
   lists (select lists, RETURNING, OUTPUT) with the command policies'
   lexer, without literals and comments, skipping qualifiers and function
   names. When they name more sensitive columns than the result returns
   under their own names, or name one other than as an item of their own
   in the list that names the result's columns (`card AS x`,
   `substr(card, 1, 6)`, a CTE, a subquery, a later branch of a UNION),
   **every other column of the result is masked**. It errs towards
   masking too much.
5. **Refused before it runs** (code `MASKED`): SQL the gateway cannot read
   (`EXEC` of a string, `sp_executesql`, `PREPARE`, `EXECUTE IMMEDIATE`,
   `DO`, `query_to_xml`, `dblink`, `OPENQUERY`…), and a statement that names
   a sensitive column and is not a plain read (`INSERT … SELECT`,
   `UPDATE … SET x = card`, `CREATE … AS`, `SELECT … INTO`, `DECLARE
   CURSOR`). A refused statement never reaches the server and is recorded among the connection's statements as denied by the masking policy.
6. **Database clients refused**: a native client (psql, DBeaver, SSMS…)
   would see the values in clear, and rewriting each wire protocol's rows
   is left for later. A connection to which masking applies is therefore
   **workbench only**: the control plane refuses to issue (`403
   MASKED_WORKBENCH_ONLY`) or redeem a token for it (reason
   `masking_workbench_only`), and the gateway checks again. A gateway that
   does not declare `masks: true` gets no masked grant (`gateway_outdated`):
   fail closed.
7. **Edition**: Community, like command policies: it is a security control
   of the workbench, which is Community.

## Consequences

- Masking takes effect at the next query, without touching the database.
- **Text inspection, not a guarantee against every account**: a view, a
  function, a procedure, a session variable or a trigger can return what
  the gateway cannot name. A whole-row value (`SELECT t FROM t`,
  `row_to_json(t)`) needs none of these rights: such a statement is
  refused while a policy applies. Masking is complete only for an account that may read, but not
  create objects or run code: the documentation says so and the console
  repeats it.
- Amended 2026-12-10: creating or changing stored code (`CREATE` or
  `ALTER` of a function, procedure, trigger, rule, event, aggregate,
  package or type body) is refused while a policy applies, as `CREATE
  VIEW` and `DO` already were: the body is a literal the gateway does not
  read, and `SELECT f()` returned the masked column in clear. A function
  that already exists in the database still can: the masked account must
  not be allowed to execute the application's functions.
- A filter on a masked column (`WHERE email = '…'`) still works and tells
  whether a value exists: that is accepted, as in JumpServer and SQL
  Server's Dynamic Data Masking.
- Not done: masking in native client connections, masking by data type or
  content (a card number in a column called `notes`), per-user unmasking
  on approval.
