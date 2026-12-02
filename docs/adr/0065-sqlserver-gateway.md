# ADR-0065: SQL Server through the database gateway

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0032](0032-postgresql-gateway.md) (PostgreSQL),
  [ADR-0033](0033-mysql-gateway.md) (MySQL and MariaDB),
  [ADR-0034](0034-command-policies.md) (command policies),
  [ADR-0049](0049-database-gateway-replicas.md) (no unrecorded statement)

## Context

After MongoDB, P3 brings SQL Server to the database gateway
(docs/features/DATABASE-GATEWAY.md): `sqlcmd`, SQL Server Management Studio,
Azure Data Studio, DBeaver and the drivers (ODBC, JDBC, .NET, go-mssqldb).
They speak TDS, which differs from the other protocols in ways that matter for
a relay.

- **TLS is inside the protocol.** In TDS 7.x the client sends a `PRELOGIN` in
  clear, the server answers with the encryption both will use, then the TLS
  handshake travels inside `PRELOGIN` packets; once it is over, TLS records go
  on the connection as they are. The encryption can cover the sign-in only
  (`ENCRYPT_OFF`), which leaves the session in clear. TDS 8.0 (SQL Server
  2022, "strict") starts with TLS, named by ALPN `tds/8.0`, like any TLS
  protocol.
- **The password crosses in `LOGIN7`**, barely obfuscated (each byte's halves
  swapped, then XOR 0xA5). There is no challenge: whoever reads `LOGIN7`
  reads the password. Windows (SSPI, Kerberos or NTLM) and Microsoft Entra
  sign-ins exist besides.
- **Requests are messages of packets**: a SQL batch (UTF-16 text), an RPC
  (procedure calls with typed parameters, which is how drivers send
  parameterized statements: `sp_executesql`, `sp_prepexec`, cursors...), a
  transaction manager request (`BEGIN`, `COMMIT`, `ROLLBACK`), attention (the
  client's cancellation), bulk load data. Without MARS the client sends one
  request and waits for its whole reply, except attention.
- **A server may redirect the client** at sign-in (Azure SQL's redirection,
  read-only routing of availability groups).

## Decision

- **Same tokens, same life.** A token is issued for any account of an asset
  offering `sqlserver` (the built-in platform "SQL Server", port 1433), as for
  the other protocols: user name `<user>#<account>@<asset>`, each connection
  decided (protocol `sqlserver`, action `connect`), audited, reported by
  heartbeats and ended by an administrator's termination. The console's
  Databases page shows `sqlcmd -S 'tcp:<host>,<port>' -U '<user>#<account>@<asset>'`,
  which asks for the token, and an ADO.NET connection string without it.
- **The listener** is `BASTION_DB_SQLSERVER_ADDR` with the certificate of the
  other listeners. Compose publishes it on
  `127.0.0.1:${BASTION_SQLSERVER_PORT:-11433}`; Helm opens it with
  `dbGateway.postgresTLSSecret` unless `dbGateway.sqlserverEnabled` is false.
  The console shows `BASTION_DB_PUBLIC_SQLSERVER_PORT` (Helm
  `dbGateway.service.publicSQLServerPort`, default the service's
  `sqlserverPort`).
- **The whole client connection is encrypted, whatever the client asks.**
  To a TDS 7 client asking for encryption (`ENCRYPT_ON`, `ENCRYPT_REQ`) the
  gateway answers `ENCRYPT_ON`; to one offering the sign-in only
  (`ENCRYPT_OFF`) or nothing, `ENCRYPT_REQ`, which makes clients encrypt
  everything; one that will not do TLS fails the handshake. The handshake in
  `PRELOGIN` packets is TLS 1.2 at most and without resumption, as clients do
  it; each flight of it is one message. A TDS 8 client gets TLS 1.2 or 1.3
  with ALPN `tds/8.0`, then its `PRELOGIN` answered inside TLS. MARS is
  refused in `PRELOGIN`.
- **The token is the `LOGIN7` password.** TDS 7.2 (SQL Server 2005) and
  later only. Refused with a sign-in error (18456) saying why: Windows and
  Microsoft Entra sign-ins, a change of password, a database file to attach,
  a user name without `#` and `@`, a token the control plane does not
  accept.
- **Signing in to the server** with the account's password from OpenBao: a
  `PRELOGIN` asking for encryption, TLS in `PRELOGIN` packets, then a
  `LOGIN7` rebuilt from the client's (its application, host, language,
  database, packet size, client ID and UTF-8 support) with the account's
  name and password, the asset's address as the server name, TDS 7.4 for a
  TDS 8 client, and nothing else: no SSPI, no file to attach, no change of
  password, no other feature (session recovery, federated authentication,
  Always Encrypted are left out). **The link is always TLS**: a server that
  offers none, or encrypts the sign-in only, is refused, since `LOGIN7` would
  carry the password. `BASTION_DB_SERVER_TLS` decides only the verification:
  `prefer` and `require` do not verify the server's certificate against
  authorities (SQL Server makes itself one when it has none) but trust the
  first one seen for the asset and then require it
  ([ADR-0105](0105-sqlserver-certificates-trusted-on-first-use.md)),
  `verify-full` verifies it for the asset's address. A server that redirects the client is refused. The
  server's answer to the sign-in goes to the client as it came (`LOGINACK`,
  its version, the database, the packet size); when the server refuses the
  sign-in, the client gets the gateway's error with the server's reason
  (such as a database that does not exist).
- **Requests.** Batches, RPCs and transaction manager requests are read whole
  (at most 64 MB, over that refused) and recorded before the server sees them
  (source `sql`, so no migration): a batch as its text; each call of an RPC
  as the T-SQL it runs for the procedures that run text (`sp_executesql`,
  `sp_prepare`, `sp_prepexec`, `sp_cursoropen`, `sp_cursorprepare`,
  `sp_cursorprepexec`), not again for the calls on a handle (`sp_execute`,
  `sp_cursorfetch`...), as `EXEC <procedure> <parameters>` otherwise, with
  the values of parameters named like a password or a secret, and the
  credentials of `sp_addlogin`, `sp_password`, `sp_setapprole` and the like,
  as `'***'` (in batches too, by position or parameter name); only the
  system's procedures (by ID, or in no schema or `sys`) are read as text or
  skipped, a user's procedure of the same name is recorded as `EXEC`; a transaction manager request as `BEGIN TRANSACTION`,
  `COMMIT TRANSACTION`, `ROLLBACK TRANSACTION` or `SAVE TRANSACTION`.
  Statements are redacted as in the other dialects, plus `SECRET =` and
  `N'...'` literals. A request that cannot be recorded is refused (ADR-0049);
  so is an RPC with Always Encrypted parameters, which the gateway cannot
  read. The request itself is relayed unchanged.
- **Command policies** (ADR-0034) apply with the protocol `sqlserver`: T-SQL,
  split into statements at `;` and at line breaks (T-SQL needs no `;`), with
  `[names]`, `N'...'`, nested `/* */` comments and `--` comments understood.
  A refused request never reaches the server, which is idle (one request at a
  time): the client gets error 229 (permission denied, class 14) with
  `command refused by the BastionOS policy "<name>"`, and the session goes
  on. In a transaction, the transaction goes on without the refused statement,
  as on PostgreSQL and MySQL.
- **Relayed as they come**: attention, at any time (the server's answer ends
  the request), and bulk load data, whose `INSERT BULK` was recorded and
  checked. Any other message after sign-in (another `LOGIN7`, SSPI,
  `PRELOGIN`) ends the connection as a protocol violation.

## Alternatives considered

- **Leaving the client's choice of encryption**: `ENCRYPT_OFF` would carry
  the token protected but the session in clear, between the client and the
  gateway. Every current driver does TLS; the gateway requires it.
- **Following redirections**: the gateway would have to reach a server the
  asset does not name. An asset names the server it reaches; Azure SQL is
  reached through its proxy mode.
- **Windows sign-in to the gateway**: the gateway would need to be in the
  domain and map Windows accounts to BastionOS users; the console's tokens
  serve every client.
- **MARS**: several requests at once on one connection, each with its own
  reply. Refusing it keeps one request at a time, so a refusal answers the
  request in place of an idle server. Drivers fall back without it.

## Consequences

- Each request costs a call to the control plane before it runs. The gateway
  suits people and their tools, not an application's traffic.
- Command policies read the text: dynamic SQL built in T-SQL (`EXEC(@sql)`)
  and procedures can do more than they say. The account's permissions on the
  server are the real limit; policies are defense in depth.
- A batch is one record, as clients send it; tools such as `sqlcmd` cut
  scripts at `GO` themselves.
- The gateway's tests run go-mssqldb (BSD-3-Clause) through the gateway to a
  TDS server written in the tests (TDS 7 and 8, requests, transactions,
  attention), and to a real SQL Server named by `BASTION_TEST_SQLSERVER_URL`:
  in CI, SQL Server 2022 Developer, Microsoft's image, free for development
  and tests, whose EULA the product owner accepted for the CI (2026-11-20).
  BastionOS ships no SQL Server.
- Not done: Windows (SSPI) and Microsoft Entra sign-ins, to the gateway or to
  the server; servers configured for strict encryption only (TDS 8 to the
  server); MARS; redirection; Always Encrypted parameters; per-asset roots or
  pinning of servers' certificates.
