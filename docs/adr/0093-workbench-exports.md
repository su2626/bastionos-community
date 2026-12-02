# ADR-0093: Exports from the SQL workbench

- Status: Accepted (asked by the product owner, 2026-11-22: "dump une base,
  table, schéma etc et du coup de le télécharger sur navigateur")
- Date: 2026-11-22

## Context
The graphical mode of the workbench (ADR-0092) shows a database's tables;
administrators also want to take them away: a table, a schema or a whole
database, as a SQL script that recreates it or as CSV. A dump is a bulk
copy of data: it must be granted on its own, recorded, and pass the same
command policies and records as any other query (ADR-0073). Running
`pg_dump` or `mysqldump` beside the gateway would need their own access to
the database and would bypass both.

## Decision
- **A new access policy action, `export`.** `connect` does not include it:
  an access policy must name it, as for `download` and `upload` (ADR-0024).
  Existing deny policies that took every action are given `export` too, as
  is any deny policy written without actions (migration 0073). Access
  Workflow may grant it (premium ADR-0002).
- **The gateway checks the session's grant.** The workbench's protocol
  servers note the grant they received from the control plane on the
  workbench's in-memory connection; the workbench exports only when its
  actions include `export`, else `EXPORT_DENIED`.
- **Exports are queries of the session.** The browser sends
  `export {id, format, database, objects: [{schema, table}]}` (at most
  2000 tables; the console sends at most 999 and refuses, rather than
  cut, a schema or database with more), or `export {id, format: csv, sql}`
  for every row of a query of the editor, beyond the display's limits;
  the gateway reads the catalogue and the rows with ordinary queries, each
  marked `/* BastionOS: export */` (after the user's own query, as typed),
  through the protocol server: command policies decide each one and the
  records keep them. One operation runs at a time, queries and exports
  alike; an export can be cancelled.
- **Streamed to the browser.** The file goes as `export_data` messages of
  192 KiB (base64), then `exported {name, bytes, sha256}`; the browser
  saves it. It is never stored by BastionOS. `BASTION_DB_EXPORT_MAX_MB`
  (default 256, 0 for no limit, at most 16384) bounds it: beyond,
  `EXPORT_TOO_LARGE` and nothing is saved.
- **Formats.** `sql`: per table a `CREATE TABLE` (columns, defaults,
  identity or auto-increment, generated columns, primary key, unique and
  check constraints) and `INSERT`s of 100 rows, with the engine's quoting:
  PostgreSQL (DDL from `pg_attribute`, identity sequences set after the
  data), MySQL and MariaDB (`SHOW CREATE TABLE`, mysqldump's header; generated columns are left
  out, columns with an expression default such as `CURRENT_TIMESTAMP`
  keep their values),
  SQL Server (DDL from `sys.columns`, `SET IDENTITY_INSERT`). Indexes,
  foreign keys, views, triggers and grants are not exported. `csv`
  (RFC 4180): one table or a query gives a `.csv`, several tables a `.zip`
  of them. Oracle:
  `EXPORT_UNSUPPORTED` for now.
- **Recorded.** Each export is reported to the control plane as a file
  operation `export` of the connection, with its size, its SHA-256 and
  its result (`ok`, `failed`, `denied`, `interrupted`), audited and shown
  with the connection's transfers. The record of a query's export names
  the query with its credentials redacted, as the statement records do. The control plane accepts this report
  from the database gateway for `export` only.

## Consequences
- An export restores on the same engine: tested round trip (export, drop,
  restore, compare) on PostgreSQL 17, MySQL 8.4, MariaDB 11.4 and SQL
  Server 2022.
- It is not a backup tool: no consistent snapshot across tables, no
  indexes or foreign keys, bounded size. `pg_dump` and its kind remain the
  tool for that, outside BastionOS.
- Migration 0073 widens the actions of access policies, connections and
  transfers, and adds `file_transfers.sha256`.
