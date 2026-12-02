# ADR-0073: SQL workbench in the console

- Status: Accepted (2026-11-20)
- Date: 2026-11-20

## Context
P3 asks for a web database workbench (JumpServer parity, Community): run
SQL against a database account from the browser, without a native client
or a connection token. Every statement must still go through the database
gateway: its command policies (ADR-0034), its statement records, the
record of each execution of a prepared statement (ADR-0068), expiry and
termination. A second path to the databases, with its own policy checks,
would drift from the gateway's and is refused.

## Decision
- **A terminal ticket of mode `sql`** (migration 0061): asked for with
  `POST /orgs/{orgId}/terminal-tickets`, like a terminal's, for an account
  of an asset offering PostgreSQL, MySQL/MariaDB or SQL Server (in that
  order when it offers several; the answer names the protocol, `409
  NOT_SQL` otherwise). Access is decided at once for the console, and
  again, audited, when the ticket is redeemed, needing `connect`.
- **The gateway's own client.** The browser opens a WebSocket on
  `/sql/ws`, a listener of the database gateway (`BASTION_DB_WEB_ADDR`),
  proxied by the console's web server and the ingress like `/terminal/ws`.
  Its first message carries the ticket and the client user name
  (`user#account@asset`). The gateway then opens, with an ordinary driver
  (pgconn, go-sql-driver/mysql, go-mssqldb), a client connection into its
  own protocol server over an in-memory listener, giving the ticket as the
  password. From there the session is a database session like any other,
  the same code: policies, records, heartbeats, termination.
- **Redemption.** The control plane takes a token without the `bdt_`
  prefix at `/database` as a workbench ticket: of mode `sql`, redeemed
  once, by the database gateway only; the console session that asked for
  it must still be signed in with its second factor; the user name given
  must be that of the ticket's user, account and asset; the connection is
  decided from the address the console was used from. A session that came
  through an access relay opens no workbench (the gateway also refuses a
  request the relay entry marked). The SSH gateway refuses a ticket of
  mode `sql`.
- **Results.** One query at a time; 1,000 rows of each result, values cut
  at 4 KiB, 4 MiB in all (each result, row and value also counted for
  its room, so NULLs and empty values are bounded too), 100 results; the
  rows and results beyond are counted, not sent or held. NULL is
  shown as such, binary values in hexadecimal. A query is cancelled at the
  server (PostgreSQL's cancel request, SQL Server's attention); the MySQL
  driver cancels by closing its connection, which ends the session, and
  the console opens another.
- **In the console.** A page opened in its own tab from the databases
  page: an editor (Ctrl+Enter, the selection alone when there is one),
  the results, the queries of the page (kept in the tab's memory only),
  the watermark (ADR-0071) over the results. Both skins.

## Consequences
- Nothing new to audit or police: the workbench is one more client of the
  gateway, decided like the others. Its sessions appear among the
  connections, with their statements, and can be terminated.
- Redis and MongoDB, whose clients are not SQL, do not open in the
  workbench. No export of results beyond copying them, for now. The
  schema browser came with ADR-0092.
- The protocol servers are served on a second, in-memory listener; their
  TCP listeners are unchanged.
