# ADR-0110: Native Oracle thin clients through the database gateway

- Status: Accepted
- Date: 2026-11-29
- Amends: [ADR-0088](0088-oracle-workbench.md) (Oracle in the SQL
  workbench only, no connection token)
- Builds on: [ADR-0032](0032-postgres-gateway.md) (connection tokens),
  [ADR-0065](0065-sqlserver-gateway.md) (SQL Server through the gateway)
- Edition: Enterprise Basic (feature `oracle`, as Oracle assets already are)

## Context

Oracle assets could only be opened in the console's SQL workbench
(ADR-0088). DBAs and developers work in SQL Developer, DBeaver or their own
programs (JDBC, python-oracledb, go-ora): without a native path they keep
direct access to the database, which the bastion is meant to remove.
JumpServer offers this path; it was the last database gap with it.

Oracle's protocol (TNS for the transport, TTC for the calls) is not
documented. Its sign-in, O5LOGON, never sends the password: both sides
prove they know a verifier derived from it. A relay cannot simply rewrite a
user name and a password as for PostgreSQL or SQL Server. It has to run
the sign-in as a server toward the client and as a client toward Oracle.

## Decision

A TNS/TTC relay in the database gateway, `services/db-gateway/internal/oracle`,
listening on `BASTION_DB_ORACLE_ADDR` (Compose and Helm `:12484`, published
as `BASTION_ORACLE_PORT`, shown by the console from
`BASTION_DB_PUBLIC_ORACLE_PORT`).

**Routing by service name.** Oracle clients cannot carry
`<user>#<account>@<asset>` in a user name as other clients do: Oracle user
names are limited and upper-cased. The console issues a token for an Oracle
account with the database's own service name (`oracle_service`, for
example `FREEPDB1`). The token gets a service name of its own,
`bastion_<42 base32>`: the 16 bytes of the organization and 10 random bytes.
That service name is the route. The client connects to
`tcps://<gateway>:12484/bastion_…` with the token as its password. The user
name it types is ignored: the route names the user, the account and the
asset. Migration 0081 adds the route, the database's service name and the
token's verifier to `database_tokens`.

**The token and its verifier.** The token is `bdt_` and 18 random bytes in
base64url, 28 characters, under the 30 bytes go-ora accepts. Because
O5LOGON needs a verifier and not a hash of our choosing, the control plane
keeps the token's 12C verifier (PBKDF2-SHA512, 4096 rounds, a 16-byte salt)
next to its SHA-256. The verifier is a password equivalent for O5LOGON, so:

- it lives only as long as the token (at most 24 hours), and goes with the
  token's revocation;
- the gateway gets it only for a route that exists, whose token is live and
  whose user is active (`POST /gateway/v1/database/oracle-route`, database
  gateway only), and then redeems the token itself as for other protocols
  (`POST /gateway/v1/database`, protocol `oracle`, the route in
  `oracle_route`), which writes the audit and opens the session;
- an Oracle token is valid only with its route, and a route only with its
  token.

**Both sign-ins.** The gateway (`libs/go/platform/o5logon`) checks the
client's proof with the verifier, then signs in to Oracle as the account
with the password from OpenBao, as any O5LOGON client would. The
account's password never reaches the client. The gateway always announces
long passwords (O9LOGON_LONG_PASSWORD) to the server, so accounts whose
passwords are over 30 bytes work whatever the client.

**Thin clients only, over TCPS.** The client side is always TLS, with the
gateway's database certificate. Oracle's own network encryption (NNE) and
OCI (thick) clients such as SQL\*Plus are refused: the gateway turns off
the negotiation features it would have to relay blindly (out-of-band
breaks, fast authentication, end-of-response markers) and refuses a client
whose data type negotiation is not a thin client's. The link to Oracle
follows `BASTION_DB_SERVER_TLS` as for the other databases (TCP or TCPS).

**Every call read whole.** The gateway reads each request as the server
will, before any of it goes on: statements, binds and their values,
defines, fetches, LOB operations, commits, cursors, pings. A statement's
text is classified as Oracle does (its kind, its binds, the
`RETURNING … INTO` binds that carry no value), checked against the command
policies and recorded (source `sql`, dialect Oracle) before the server sees
it. A refusal answers the client with ORA-01031 and the session goes on. A
function the gateway does not know, or a request it cannot read with
certainty, is refused; one it cannot place ends the connection.
`ALTER SESSION` statements sent with the sign-in are checked like any
other.

## Consequences

- JDBC thin (SQL Developer, DBeaver, ojdbc11), python-oracledb (thin) and
  go-ora were tested through the gateway against Oracle Free 23ai: queries,
  batches, CLOBs (with JDBC's LOB prefetch), PL/SQL with out binds,
  `RETURNING`, server errors and policy refusals. node-oracledb thin and
  ODP.NET Core speak the same thin protocol and are expected to work.
- Not supported in this version: OCI clients, NNE, Advanced Queuing,
  distributed transactions, direct path loads, pipelined calls. Bind values
  are not written in the records (the statements are).
- A request that announces more data than the client sends keeps its
  session waiting until the client closes it or the session ends.
- The workbench (ADR-0088) is unchanged.
- The Oracle relay is tested without Oracle (negotiation fixtures from each
  client) and against Oracle when `BASTION_TEST_ORACLE_URL` is set.
- The protocol was learnt from python-oracledb's thin implementation
  (Apache 2.0 or UPL) and checked against captures of each client; it is
  credited in the package's documentation. No code was copied.
