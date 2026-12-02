# ADR-0092: A graphical mode in the SQL workbench

- Status: Accepted (asked by the product owner, 2026-11-22: "à la
  connexion j'ai le choix soit cli et je tape des commandes, soit au final
  un mode graphique", a tree "comme on pourrait retrouver sur phpmyadmin")
- Date: 2026-11-22

## Context
The SQL workbench (ADR-0073) is an editor and its results. Administrators
used to phpMyAdmin, pgAdmin or SQL Server Management Studio expect to
browse a database: its schemas, its tables and views, their rows, columns
and indexes, without writing the catalogue queries themselves. A browser
with its own access to the databases would bypass the gateway's command
policies and records, which ADR-0073 refuses.

## Decision
- **Two modes of one session.** The workbench opens in "command line"
  (the editor) or "graphical" mode, chosen from the Databases page (a
  second link) or in the workbench's bar, and remembered per account in
  the browser (`mode` in the address wins). Both use the same session, so
  switching opens nothing new.
- **The browser is a client of the session.** Every element of the tree,
  every page of rows, every count and structure is an ordinary query sent
  over the workbench's WebSocket, one at a time like the others. The
  gateway does not know the modes: its command policies decide each
  query, it records each statement, and a refused query shows its reason
  in the panel. Each query of the browser ends with the comment
  `/* BastionOS: browse */`, so the records tell them from typed queries.
- **Catalogue queries per engine.** PostgreSQL (`pg_database`,
  `information_schema`, `pg_index`), MySQL and MariaDB
  (`information_schema`), SQL Server (`sys.*`), Oracle (`ALL_*`). Names
  are quoted for their engine (identifiers and literals, with quotes and
  backslashes doubled where the engine reads them), and checked against
  real servers with names holding quotes and backslashes.
- **Read only, bounded.** The panel sends only `SELECT` statements (and
  `SELECT COUNT(*)` when asked): the tree lists at most 999 objects of a
  schema (below the 1,000 rows of a result, so a longer list is seen), rows come 100 at a time with `ORDER BY` on a chosen column, and
  results keep ADR-0073's limits. Changing data is done in the editor:
  "edit" there puts the panel's query in it.
- **Watermark** over the panel as over the results.

## Consequences
- Nothing new to authorise, police or audit; a policy that refuses
  catalogue queries leaves the tree empty, with the reason.
- Browsing a database writes its catalogue queries to the session's
  statements: the comment lets an auditor filter them.
- Redis and MongoDB still do not open in the workbench.
- Exports (a database, schema or table downloaded from the browser) are
  not part of this decision.
