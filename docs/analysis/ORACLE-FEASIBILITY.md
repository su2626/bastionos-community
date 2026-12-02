# Oracle through the database gateway: feasibility and licensing

- Date: 2026-11-21
- Backlog: EP-DB-05 (P5); risk R-3 ([GAP-ANALYSIS](GAP-ANALYSIS.md))
- Status: §3.1 built ([ADR-0088](../adr/0088-oracle-workbench.md)); §3.2
  not started. The product owner accepted the Oracle Free Use Terms for CI
  (2026-11-21, §5).

## 1. What is asked

JumpServer EE proxies Oracle (parity matrix: "Native DB proxy: Oracle").
BastionOS customers with Oracle databases ask for the same thing they
already get for PostgreSQL, MySQL, SQL Server, MongoDB and Redis
(ADR-0032 to ADR-0065):

- a native client (SQL\*Plus, SQL Developer, DBeaver, JDBC, python-oracledb)
  connects to the gateway with a connection token;
- the gateway signs in to the server with the account's password from
  OpenBao, so the password never reaches the user;
- each statement is recorded and checked against the command policies
  before the server sees it;
- the console's SQL workbench (ADR-0073) works with Oracle too.

## 2. The protocol

Oracle Net (TNS) carries the Two-Task Common protocol (TTC). Oracle does
not publish either one. It is known through open-source drivers that
speak it without Oracle's libraries:

| Implementation | Language | License | Side |
|---|---|---|---|
| python-oracledb, thin mode | Python | Apache 2.0 or UPL (Oracle's own) | client |
| node-oracledb, thin mode | JavaScript | Apache 2.0 or UPL (Oracle's own) | client |
| JDBC thin (ojdbc) | Java | Oracle Free Use Terms, closed source | client |
| go-ora (sijms/go-ora) | Go | MIT | client |

Oracle publishes python-oracledb and node-oracledb itself, under open
licenses. Their source is a readable description of the protocol from its
owner. That lowers the legal risk of interoperating compared with
reverse engineering. In the EU, interoperating is also protected by
Directive 2009/24/EC, art. 6. No server-side implementation is public:
the gateway would be the first one we know of outside Oracle.

The layers a proxy must handle:

1. **TNS packets**: CONNECT (the connect descriptor, with `SERVICE_NAME`),
   ACCEPT, REFUSE, REDIRECT, RESEND, DATA and MARKER (break/reset). The
   packet size is negotiated, and so is the SDU (session data unit).
2. **Encryption**: either TLS (TCPS, the listener's `tcps` port) or
   Oracle's Native Network Encryption (NNE, negotiated inside TNS with
   AES and a SHA-2 checksum). The gateway must refuse NNE on the client
   side, as it refuses MARS for SQL Server. Otherwise it cannot read the
   statements. With the server, it can use TCPS, or NNE through go-ora.
3. **TTC negotiation**: the protocol (`TTIPRO`) and data type (`TTIDTY`)
   messages fix the versions and the representation of each type for the
   session.
4. **Authentication (O5LOGON)**: two round trips (`AUTH_SESSKEY`, then
   `AUTH_PASSWORD`). The verifier is 12C (PBKDF2 then SHA-512), or 11G
   (SHA-1) on old servers. Session keys are exchanged encrypted under the
   verifier. Kerberos, RADIUS and certificate sign-ins use other services.
5. **Statements**: the `OALL8` function carries the SQL text, the binds
   and the fetches. Other functions handle cursors, LOBs, transactions
   (`OCOMMIT`, `OROLLBACK`) and logoff. `OALL8` messages differ between
   TTC versions (11.2, 12.1, 18 to 23ai).

## 3. Two ways in

### 3.1 The SQL workbench with go-ora: low effort

The workbench already opens a client session of its own against
PostgreSQL, MySQL and SQL Server (ADR-0073), through the gateway's own
protocol server for each, which applies the policies and records. There is
no Oracle protocol server, so for Oracle the workbench does that work
itself, with the same `dbcore` code, and signs in with go-ora as an
ordinary client: no server side, no O5LOGON to implement
([ADR-0088](../adr/0088-oracle-workbench.md)).

- Effort: about a week, tests included.
- Covers: browser users and auditors.
- Leaves out: native clients and tools (SQL Developer, DBeaver, scripts).

### 3.2 A native TNS proxy: high effort

The gateway is an Oracle server toward the client and an Oracle client
toward the database:

1. **Client leg**: TCPS only; NNE refused (`REFUSE` with a clear error).
   The connect descriptor carries `<user>#<account>@<asset>` (or the
   `SERVICE_NAME` of a gateway alias), and the gateway checks the
   connection token.
2. **Client sign-in**: the gateway plays O5LOGON's server side. It knows
   the token, so it can compute a 12C verifier for it and check
   `AUTH_PASSWORD`. Only 12C is accepted (as SQL Server refuses Windows
   sign-ins).
3. **Server sign-in**: go-ora signs in with the account's password from
   OpenBao, over TCPS (verify-full) or NNE.
4. **After sign-in**: the client's TTC negotiation is forwarded to the
   server, so that both sessions agree, and DATA packets are then relayed.
   The gateway decodes `OALL8` for the SQL text (records and policies),
   and refuses the functions it cannot read rather than forward them
   blind (fail closed, as for MongoDB compression and SQL Server MARS).
   Before the server sees a refused statement, the client gets an
   ORA-style error (for example `ORA-01031: insufficient privileges`)
   with the gateway's reason.

- Effort: four to six weeks. Most of it is the server side of O5LOGON and
  the decoding of `OALL8` across versions, plus a compatibility matrix:
  JDBC thin, python-oracledb thin, SQL\*Plus with Instant Client (thick,
  TCPS), and SQL Developer. Servers 19c (the long-term release most
  customers run), 21c and 23ai.
- Risks:
  - Undocumented and changing: a new client or server release can change
    `OALL8`. CI must run the matrix on every change.
  - Thick clients configured for NNE are refused. Their configuration
    must move to TCPS, which some DBAs will resist.
  - Proxy authentication, Kerberos, RADIUS, wallets with certificates and
    `SYSDBA` over the network get no support in a first version.
  - Connection Manager and RAC redirects (`REDIRECT`) are refused, as
    SQL Server's redirection is.
  - No public server implementation exists to compare against. Our tests
    would be the only proof.

## 4. Recommendation

1. **Now**: build the SQL workbench with go-ora (§3.1). It is low risk,
   gives value quickly, and brings the Oracle test server into CI.
2. **Then**, if customers ask for native clients: build the TNS proxy
   (§3.2) behind a setting that is off by default, marked experimental
   until the compatibility matrix passes on 19c and 23ai.
3. Keep Oracle in Community, like every other database protocol (parity
   matrix). The licensing below concerns testing, not selling.

## 5. Licensing: decisions for the product owner

- **Oracle Database Free (23ai) in CI.** It is distributed under the
  Oracle Free Use Terms and Conditions, which allow use for development,
  testing and prototyping. Running it in our CI, the way SQL Server 2022
  Developer runs under its EULA (ADR-0065), needs the product owner to
  accept those terms. The official image is
  `container-registry.oracle.com/database/free`. The community image
  `gvenzl/oracle-free` has Apache 2.0 scripts, and the database inside it
  is under the same terms.
- **Oracle 19c for the compatibility matrix.** It needs an Oracle license
  or an OTN developer license. Its image cannot be redistributed, so it
  cannot be pulled in public CI. It would run on our own runners, from an
  image built locally, or not at all, with 23ai Free as the only server.
- **Dependencies.** go-ora is MIT: it is compatible with a proprietary
  product, and its notice must be shipped. Nothing of Oracle's (Instant
  Client, ojdbc) is shipped or linked. JDBC thin and Instant Client are
  used only in CI, as test clients, under their own terms.
- **Trademarks.** "Oracle" is used only to name the database supported,
  never in a product name.
