# Data masking (EP-DB-MASK)

Status: **implemented** in the SQL workbench for PostgreSQL, MySQL,
MariaDB, ClickHouse, SQL Server and Oracle
([ADR-0108](../adr/0108-data-masking.md)).

**Availability:** Community. Part of the core; no premium license.

Masking policies show the values of sensitive columns (card numbers,
e-mail addresses, phone numbers, IBANs…) masked in the SQL workbench, to
the users and on the accounts they name. The database is not changed: the
gateway masks the values before they leave it.

## 1. Model

| Field | Meaning |
|---|---|
| `name`, `description` | Name unique per organization regardless of case. |
| `status` | `active` or `disabled`. |
| `priority` | 1 to 1000. Lowest first, then name: **the first policy that names a column masks it**. |
| `columns` | 1 to 50 patterns of column names, matched regardless of case. `*` stands for any run of characters, `?` for one: `card_number`, `*iban*`, `phone*`. A pattern of wildcards only (`*`) is refused. |
| `mask_text` | 1 to 32 printable characters, default `******` (ADR-0160): what `redact` shows; its first character fills `partial` and `email`. |
| `method` | `redact`: the mask text. `partial`: keeps `keep_start` and `keep_end` characters (0 to 16, at least one) and replaces the others with `*`, never showing more than a third of the value on each side; under three characters, redacted. `email`: `j***@example.com`; a value that is not an address is redacted. `hash`: 16 hexadecimal digits of SHA-256 salted with the policy's ID; equal values stay equal within a policy. |
| `protocols` | `postgresql`, `mysql` (MariaDB and ClickHouse too), `sqlserver`, `oracle`; none for all. |
| `subjects` | Users and groups; **none: every member**. A disabled group still masks. |
| `targets` | Nodes (every asset below them), assets and accounts; **none: every database account**. |
| `user_filter`, `asset_filter`, `account_names` | As for access policies (ADR-0160): users and targets chosen by attributes, accounts by username. A filter replaces the subjects or targets. |
| `version` | Goes up with each change; the audit event of a connection names the policies and versions it carried. |

API: `GET/POST /orgs/{orgId}/masking-policies`,
`GET/PUT/DELETE /orgs/{orgId}/masking-policies/{policyId}`, with
`policies:read` and `policies:write`. Console: **Console → Access control →
Data masking** (code `MSQ`), with a preview of the method. A node named by
a policy cannot be deleted; an account named by one is disabled instead.
Deleting an asset takes it out of the policy, and deletes a policy that
names nothing else (ADR-0164).

## 2. What is masked

- Results of the workbench, command line and graphical mode, before a cell
  is clipped. NULL stays NULL. The header of a masked column carries a
  *masked* mark, and the result says how many columns are masked.
- Exports: a table, a schema or the database as SQL or CSV, and a query's
  rows as CSV.
- **Renamed or computed columns.** The gateway reads the query's output
  lists (select lists, `RETURNING`, `OUTPUT`) without literals and
  comments. When a sensitive name there is not an item of its own in the
  list that names the result's columns (`card_number AS x`,
  `substr(card_number, 1, 6)`, a CTE, a subquery, a later branch of a
  `UNION`), or the lists name more sensitive columns than the result
  returns under their own name, every other column of that result is
  masked too, by the first such policy. `SELECT *, card_number AS x`
  masks every column. A column only filtered on
  (`WHERE email = …`) or sorted by masks nothing.

## 3. What is refused

Refused before it reaches the server, with the code `MASKED` and the name
of the policy, and recorded among the connection's statements as denied by
that policy (its audit event names it):

- SQL the gateway cannot read, whenever a policy applies: `EXEC('…')`,
  `EXEC @sql`, `sp_executesql`, `PREPARE`, `EXECUTE`, `EXECUTE IMMEDIATE`,
  `DO`, `query_to_xml` and its kin, `dblink`, `OPENQUERY`, `OPENROWSET`.
- A statement that names a sensitive column and could keep or pass on its
  values: `INSERT … SELECT`, `UPDATE … SET x = card_number`,
  `CREATE TABLE/VIEW … AS`, `SELECT … INTO`, `DECLARE … CURSOR`. Reads
  (`SELECT`, `WITH`, `EXPLAIN`, `SELECT … FOR UPDATE`) and writes that name
  no sensitive column run as usual.
- **Database clients.** A connection to which a policy applies is
  workbench only: issuing or redeeming a database token for it is refused
  (`403 MASKED_WORKBENCH_ONLY`, reason `masking_workbench_only` in the
  audit), and the gateway checks again.

## 4. Limits

This is a reading of the SQL text, on top of the database's privileges,
not a replacement for them. A view, a function, a procedure, a trigger or
a session variable can return values under a name the gateway cannot tie
to a sensitive column. A statement that reads a whole row as one value
(`SELECT t FROM t`, `row_to_json(t)`, `ROW(t.*)`, `t.*::text`,
`JSON_OBJECT(*)`, `FOR JSON`, `FOR XML`) is refused while a policy
applies, and so is one that renames columns by position (`FROM t AS
s(a, b)`, `WITH s(a, b) AS (SELECT * …)`): name the columns instead. A statement
that keeps values in a user or session variable (`@x := …`, `SELECT @x =
…`, `INTO @x`, `SET @x = (SELECT …)`, `set_config` of a value that is not
a literal) or that writes columns it does not name (`INSERT … SELECT *`)
is refused too. A column that bears the name of a
table or alias of its statement reads as one: qualify it (`s.status`). **Give masked users an account that may read but
neither create objects nor run code**, nor write to any table: the
guarantee then holds (an `INSERT … SELECT` copying a sensitive column is
refused, but the refusal is a reading of the text too). Masking
by content (a card number in a `notes` column) and masking in native
clients are not done.

## 5. Acceptance criteria

- [x] A policy on `card_number` (partial, 4 kept at the end) and `email`
      shows `************1111` and `j***@example.com` in a `SELECT *` and
      leaves other columns as they are.
- [x] `card_number AS c`, `substr(card_number, 1, 20)` and a CTE renaming
      `email` show no value in clear.
- [x] `CREATE TEMP TABLE … AS SELECT card_number`, `PREPARE`,
      `query_to_xml(…)` and `DO $$ … $$` are refused and never reach the
      server.
- [x] A keyword used as an alias (`SELECT 1 minus, card_number x`) does
      not end the select list early (PT3-DB-01); a T-SQL `INSERT INTO t`
      and its `SELECT card_number` on the next line are refused as one
      statement (PT3-GWENTERPRISE-01).
- [x] CSV and SQL exports of a table, and a query export, are masked.
- [x] A database client using a masked grant is refused and its
      connection ends with `masking_workbench_only`.
- [x] Users, groups, nodes, assets, accounts and protocols scope a policy;
      a disabled policy masks nothing.

Tests: `libs/go/platform/datamask`, `services/db-gateway/internal/workbench`
(`TestWorkbenchMasksPostgreSQL` on a real server),
`services/controlplane/internal/service` (`TestMaskingPolicies`),
`web/src/pages/MaskingPolicies.test.tsx`.
