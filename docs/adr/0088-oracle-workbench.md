# ADR-0088: Oracle Database in the SQL workbench

- Status: Accepted (2026-11-21;
  the Oracle Free Use Terms for CI accepted by the product owner the same
  day)
- Date: 2026-11-21

## Context
Customers with Oracle databases ask for what they get for PostgreSQL,
MySQL, SQL Server, MongoDB and Redis. The feasibility study
([ORACLE-FEASIBILITY](../analysis/ORACLE-FEASIBILITY.md)) recommends the
SQL workbench first, and a native TNS proxy only if customers ask for
native clients: Oracle publishes no server side of its protocol, and
writing one is four to six weeks of work with a moving target.

The workbench of ADR-0073 reaches each database through the gateway's own
protocol server, over an in-memory pipe, so that a single piece of code
applies the policies and records. There is no Oracle protocol server to
reach.

## Decision
- **The workbench opens Oracle itself.** For protocol `oracle`, the
  database gateway's workbench does what a protocol server does, with the
  same `dbcore` code: it redeems the ticket (`/database`, protocol
  `oracle`), compiles the grant's command policies, unwraps the account's
  password, signs in to the server with go-ora (MIT) as an ordinary
  client, starts the connection, reports heartbeats, and ends the session
  on expiry, termination or the browser's leaving; a statement still
  running is cancelled first.
- **Statements.** The text is cut the way SQL\*Plus cuts it: a SQL
  statement ends at `;`, which is dropped; a PL/SQL block (`BEGIN`,
  `DECLARE`, `CREATE [OR REPLACE] FUNCTION|PROCEDURE|PACKAGE|TRIGGER|TYPE…`)
  ends at a line holding only `/`. `;` and `/` inside `'…'`, `q'[…]'`,
  `"…"` and comments do not count. The whole text is checked against the
  command policies first: a refused statement stops the text before any
  of it runs, and only that one is recorded. Then each statement is
  recorded, and only then sent; one that cannot be recorded is refused
  (ADR-0049).
- **Command policies read Oracle** (`cmdpolicy.Oracle`): `'…'` with
  doubled quotes, `q'X…X'` (and `nq'…'`), `"…"` names, `--` and `/* */`
  comments, statements cut at `;` and at a lone `/`. The records hide
  `IDENTIFIED BY password [REPLACE old]`, bare or quoted, with comments
  between the words counted as spaces (in every dialect, for the other
  password keywords too).
- **The link to the server** follows `BASTION_DB_SERVER_TLS`:
  `prefer` asks for Oracle's native network encryption and integrity
  (AES, SHA-2), `require` insists on them, `verify-full` speaks TCPS on
  the asset's port and verifies the certificate against
  `BASTION_DB_SERVER_CA_FILE` or the system's roots. Native encryption
  does not authenticate the server: only `verify-full` does. The sign-in
  (O5LOGON) never sends the password in clear in any mode.
- **No connection token for Oracle.** No listener serves native Oracle
  clients, so the control plane issues no token for an Oracle account
  (`409 NOT_A_DATABASE`) and redeems none (`401`); a workbench ticket
  names the protocol `oracle`. The console lists Oracle accounts on the
  Databases page with the workbench button only, and asks for the
  service name, which Oracle needs (`FREEPDB1`).
- **Not supported**: Kerberos, RADIUS and certificate sign-ins, proxy
  users, `SYSDBA` and the other administrative privileges, wallets.
  Account passwords longer than 30 bytes: go-ora v2.9.0 cannot sign in
  with them (the server answers ORA-01017, though SQL\*Plus signs in), so
  the workbench refuses them with that reason before it connects.
  Statements are not parsed beyond their cut: `EXECUTE IMMEDIATE` inside a
  block runs whatever its string builds, as a server-side `EXECUTE` does
  in the other protocols.
- **CI**: Oracle Database Free (the 26ai release, image
  `gvenzl/oracle-free:23-slim-faststart`, pinned by digest) on the
  self-hosted runners, under the Oracle Free Use Terms the product owner
  accepted; nothing of Oracle's is shipped or linked.

## Consequences
- Browser users and auditors get Oracle with the same rules, records and
  terminations as the other databases. Native clients (SQL Developer,
  DBeaver, SQL\*Plus) do not: the TNS proxy of the study stays a later
  decision.
- Two places now apply policies to a session: the protocol servers and the
  workbench's Oracle session. Both call the same `dbcore` functions
  (`NewPolicies`, `Check`, `Life`), so a change to those reaches both.
- go-ora is MIT: its notice goes with the release's third-party notices, and the SBOM lists it.
- An Oracle 19c server is not tested: its image cannot be redistributed.
  go-ora supports it; a customer's 19c is the first real check.
