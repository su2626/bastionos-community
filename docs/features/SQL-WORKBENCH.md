# SQL workbench

Status: implemented (Community, P3), [ADR-0073](../adr/0073-sql-workbench.md),
graphical mode [ADR-0092](../adr/0092-workbench-graphical-mode.md).

From the console's Databases page, an account of a PostgreSQL,
MySQL/MariaDB, SQL Server or Oracle Database asset opens in a workbench,
in a tab of its own: an editor, the results of the last query, and the queries of the
page. No native client and no connection token: the console asks for a
single-use ticket and the database gateway opens the session.

- Every statement goes through the database gateway, as from a native
  client: the command policies refuse or alert before the server sees it,
  each statement is recorded (and each execution of a prepared statement,
  ADR-0068), the session is a connection of the history, which an
  administrator can terminate, and it ends when the access expires.
- Access: `connect` on the account, decided when the ticket is asked for,
  and again when the gateway redeems it, for the console session that
  asked (signed in, second factor done) and from the address it was used
  from. Not through an external access portal.
- Editor: Ctrl+Enter runs the text, or the selection alone when there is
  one; a script runs statement by statement (PostgreSQL answers each
  statement's tag, `INSERT 0 2`). One query at a time; Cancel stops it at
  the server (with MySQL, cancelling ends the session, and Reopen opens
  another). The database is chosen in the bar (empty: the account's
  default).
- Results: 1,000 rows of each result, values cut at 4 KiB, 4 MiB in all
  (rows and values of NULLs count too), 100 results per query; the rows
  and results beyond are counted, never held by the gateway. NULL is shown as NULL, binary values in
  hexadecimal. A result can be copied as tab-separated text. In a CSV
  export, a text starting with `=`, `+`, `-`, `@`, a tab or a carriage
  return (other than a number) gets a leading `'`, so a spreadsheet does
  not run it as a formula, as in the command history export.
- Oracle Database ([ADR-0088](../adr/0088-oracle-workbench.md)): the
  workbench is the only way in (no connection token). The database is the
  service name (`FREEPDB1`), which Oracle needs. A script is cut as
  SQL\*Plus cuts it: SQL statements at `;`, PL/SQL blocks at a line
  holding only `/`; the whole script is checked before any of it runs.
  The link to the server uses Oracle's native encryption (`prefer`,
  `require`) or verified TCPS (`verify-full`). Kerberos, RADIUS,
  certificate sign-ins, proxy users and `SYSDBA` are not supported, nor
  account passwords longer than 30 bytes (a limit of the driver).
- Two modes, chosen with the account's two links on the Databases page
  or in the bar, remembered per account in the browser
  ([ADR-0092](../adr/0092-workbench-graphical-mode.md)):
  - command line: the editor and its results;
  - graphical: a tree of the databases (PostgreSQL, SQL Server), schemas,
    tables and views, with a filter; a table's rows 100 at a time, sorted
    by a column, with their count; its columns and indexes. "Edit" puts
    the query in the editor. Every element is an ordinary query of the
    session, ending with `/* BastionOS: browse */`: policies decide it,
    the statements keep it. Read only.
- Exports, from the graphical mode
  ([ADR-0093](../adr/0093-workbench-exports.md)): a table, a schema or the
  whole database, as SQL (`CREATE TABLE` and `INSERT`s, restorable on the
  same engine) or CSV (a `.zip` for several tables), downloaded by the
  browser and never stored. In the editor, "Export as CSV" downloads every
  row of the last query, beyond the display's 1,000. Only with the access policy action `export`;
  each query of the export goes through the session (`/* BastionOS:
  export */`), and the export is recorded with the connection's file
  operations with its size and SHA-256. Not Oracle. At most
  `BASTION_DB_EXPORT_MAX_MB` (256 by default, 0 for no limit).
- The queries of the page stay in the tab's memory, never in the browser's
  storage; the audit log keeps every statement.
- The session watermark covers the results.

Configuration: `BASTION_DB_WEB_ADDR` on the database gateway (Compose
`:8091`; Helm `dbGateway.workbenchEnabled`, on by default with
`postgresTLSSecret`), `BASTION_DB_WEB_ORIGINS` for more accepted Origin
hosts; the console's web server forwards `/sql/ws` there
(`BASTION_DB_GATEWAY_WEB_URL`).

Tests: control plane `internal/service` `TestSQLWorkbenchTickets`; database
gateway `internal/workbench` (against PostgreSQL, MySQL 8.4, MariaDB 11.4,
SQL Server 2022 and Oracle Database Free 26ai: policies, records, limits,
cancel, single use, termination; for Oracle also scripts with PL/SQL
blocks and the encryption of the link); console `Workbench.test.tsx`, `workbench.test.ts`, `catalog.test.ts`.

## Masked columns

Masking policies ([DATA-MASKING](DATA-MASKING.md), ADR-0108) mask the values of sensitive columns in results and exports, mark them *masked* in the grid, and refuse statements that could copy them elsewhere (code `MASKED`).
