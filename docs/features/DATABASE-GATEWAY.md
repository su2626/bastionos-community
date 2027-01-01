# Native database relay — Magnus-equivalent project scope

Native client connection and proxying is a core capability; not merely an SSH tunnel.

## Phases
1. PostgreSQL, MySQL/MariaDB: native protocol proxy + TLS + authentication + OpenBao credential injection.
2. Redis/Valkey (done, ADR-0060), MongoDB (done, ADR-0064), SQL Server (done, ADR-0065).
3. Oracle: SQL workbench (ADR-0088) and thin clients (done, ADR-0110).

## Requirements
- DBeaver, pgAdmin, psql, mysql native clients.
- AuthZ scopes on user, target asset, database, account and time window; optional JIT approval.
- Query audit: principal, target, operation category, timing, query fingerprint and safe redaction. SQL text may contain secrets and personal data; logging must be policy-driven.
- Native database privileges are defense in depth. A SQL proxy cannot guarantee semantic row-level access merely by parsing queries.
- Prepared statements, transactions, COPY/bulk transfer, cancel, pools and drivers in compatibility testing.
- Gateway HA: fresh connections shift to healthy replicas; lost in-flight transactions are not automatically resumed.

## Implementation status

The console's SQL workbench ([SQL-WORKBENCH](SQL-WORKBENCH.md), [ADR-0073](../adr/0073-sql-workbench.md))
is one more client of the gateway: the gateway opens, with an ordinary driver and the console's
ticket as the password, a session of its own PostgreSQL, MySQL or SQL Server server over an
in-memory listener (`BASTION_DB_WEB_ADDR`, WebSocket at `/sql/ws`), so everything below applies to
it unchanged. Its exports ([ADR-0093](../adr/0093-workbench-exports.md)) are queries of that session,
allowed by the grant's `export` action, bounded by `BASTION_DB_EXPORT_MAX_MB` and reported to the
control plane as file operations.

PostgreSQL is implemented in the database gateway ([ADR-0032](../adr/0032-postgresql-gateway.md)):

- Clients connect with TLS (`sslmode=require` or stricter) to the gateway's PostgreSQL port
  (Compose: `127.0.0.1:${BASTION_PG_PORT:-15432}`; Helm: `dbGateway.postgresTLSSecret`), as
  `<user>#<account>@<asset>`, with a connection token from the console as the password.
- Of the client's startup parameters, only `database`, `application_name`, `client_encoding`,
  `DateStyle`, `TimeZone` and `extra_float_digits` reach the server; every other one is dropped.
  A connection with a non-empty `options` (`PGOPTIONS`, `options=-c role=...`) is refused: use
  `SET` after connecting, which is checked by the command policies and recorded.
- The gateway signs in to the server with the account's password (SCRAM-SHA-256, MD5, or clear
  text over TLS only), then relays the session unchanged: prepared statements, transactions,
  `COPY` and cancel requests work. Statements are recorded as command records (`source: sql`);
  result sets are never read or recorded. A password literal (`PASSWORD '...'`, also `E'...'`
  and dollar-quoted), a connection string's `password=` and a URI's password are recorded as
  `***` and the record is marked redacted; the server still receives the statement unchanged.
- A cancel request arrives on a new connection and is forwarded only by the replica that holds
  the session. Helm sets `sessionAffinity: ClientIP` on the gateway's Service
  (`dbGateway.service.sessionAffinity`) so that a client's connections reach the same replica;
  behind a load balancer, `externalTrafficPolicy: Local` keeps the client's address visible.
  Without affinity, a cancel that lands on another replica is dropped.
- Each connection is decided and audited like an SSH connection, reported by heartbeats, and ended
  by an administrator's termination.
- The console's Databases page lists the PostgreSQL accounts the user may open, issues a token
  (1, 8 or 24 hours) shown once with the host, port, user name and `psql` command, and lists the
  user's tokens, which they may revoke. The address shown is `BASTION_DB_PUBLIC_HOST` and
  `BASTION_DB_PUBLIC_PORT` (Helm: `dbGateway.service.publicHost`, `publicPort`), or the console's
  own host name and port 15432.
- End-to-end test: `scripts/ssh-e2e.sh` runs a real PostgreSQL server behind the gateway.
- The link to servers follows `BASTION_DB_SERVER_TLS` (Helm `dbGateway.serverTLS`): `prefer`
  (default, TLS when offered, certificate not verified), `require`, or `verify-full` with
  `BASTION_DB_SERVER_CA_FILE` (Helm `dbGateway.serverCAConfigMap`, key `ca.crt`) or the system's
  roots. A clear-text password is sent only over a verified link.

Accounts with the credential type `certificate` ([ADR-0090](../adr/0090-database-client-certificates.md))
sign in with a client certificate that OpenBao's PKI issues for each connection (5 minutes, common
name the account's user name, never stored). It works for PostgreSQL, MySQL, MariaDB, MongoDB and
Redis, only when the gateway verifies that protocol's server (`verify-full`). The password is
optional, except for Redis. The subject is `O=BastionOS, CN=<user>, serialNumber=<organization
ID>`. Each database asset has its own authority ([ADR-0091](../adr/0091-one-authority-per-database.md)),
which an administrator sets up with **set up mTLS** in the asset's mTLS panel (or `POST
/orgs/{orgId}/assets/{assetId}/client-ca`). The panel offers the authority for download and gives
the settings below for the asset's protocols, with its certificate accounts and the organization
filled in. Until the authority exists, certificate accounts are refused
(`certificate_authority_missing`). On the server, trust that authority and:

- PostgreSQL 14 or later: `hostssl all <user> all cert clientname=DN map=bastionos` in
  `pg_hba.conf`, and in `pg_ident.conf`
  a line per user, `bastionos "serialNumber=<org>,CN=<user>,O=BastionOS" "<user>"` (the panel
  escapes names as each file needs; a name with a double quote cannot be written there). Plain
  `cert` checks the common name only: prefer the map, which also checks the organization.
- MySQL and MariaDB: `CREATE USER '<user>'@'%' REQUIRE SUBJECT
  '/O=BastionOS/CN=<user>/serialNumber=<org>'`, without a password;
- MongoDB: the user `serialNumber=<org>,CN=<user>,O=BastionOS` on `$external` (`MONGODB-X509`);
- Redis and Valkey: `tls-auth-clients yes`, with the account's password, which is what signs in.

The organization ID is in the console's organization settings and in the API (`GET /orgs`).

MySQL and MariaDB are implemented too ([ADR-0033](../adr/0033-mysql-gateway.md)):

- Clients connect with TLS (`--ssl-mode=REQUIRED` for `mysql`, `--ssl` for `mariadb`) to the
  gateway's MySQL port (Compose: `127.0.0.1:${BASTION_MYSQL_PORT:-13306}`; Helm:
  `dbGateway.mysqlEnabled` with `dbGateway.postgresTLSSecret`), as `<user>#<account>@<asset>`,
  with a connection token as the password. The same tokens serve both protocols; an account
  opens only through its asset's protocol.
- The gateway signs in to the server with `mysql_native_password` or `caching_sha2_password`'s
  fast path; the password itself (`caching_sha2_password` with an empty server cache,
  `mysql_clear_password`) goes only over verified TLS (`BASTION_DB_SERVER_TLS=verify-full`).
  With MySQL 8.4 and an unverified link, the server must have cached the account's password.
- Statements (`COM_QUERY`, `COM_STMT_PREPARE`, `COM_INIT_DB`) are recorded and redacted as for
  PostgreSQL, with MySQL's password syntax. `KILL QUERY <id>` with the connection ID the gateway
  gave the client reaches the server's thread (same replica, same account and server). A change
  of user (`COM_CHANGE_USER`) and replication are refused. `COM_FIELD_LIST` (the `mysql`
  client's completion) is recorded and checked as `SHOW COLUMNS FROM`; `COM_PING`,
  `COM_STATISTICS`, `COM_SET_OPTION`, `COM_STMT_FETCH` and `COM_RESET_CONNECTION` pass as they
  are; every other command of the protocol (`COM_PROCESS_INFO`, `COM_PROCESS_KILL`,
  `COM_REFRESH`, `COM_DEBUG`…) is refused: its SQL statement works and is recorded
  (PT3-DBWIRE-01).
- The console shows the `mysql` command with `BASTION_DB_PUBLIC_MYSQL_PORT` (Helm
  `dbGateway.service.publicMySQLPort`, default 13306).
- Tested against MySQL 8.4 and MariaDB 11.4 (`BASTION_TEST_MYSQL_URL`,
  `BASTION_TEST_MARIADB_URL`).

Redis and Valkey are implemented too ([ADR-0060](../adr/0060-redis-gateway.md)):

- Clients connect with TLS (`redis-cli --tls`, or a `rediss://` URL) to the gateway's Redis port
  (Compose: `127.0.0.1:${BASTION_REDIS_PORT:-16379}`; Helm: `dbGateway.redisEnabled` with
  `dbGateway.postgresTLSSecret`) and sign in with `AUTH <user>#<account>@<asset> <token>` or
  `HELLO 3 AUTH ...`. The console shows `redis-cli --tls -h <host> -p <port> --user ... --askpass`.
- The gateway signs in to the server as the account (an ACL user; `default` for a server with
  only `requirepass`), over the link `BASTION_DB_REDIS_SERVER_TLS` (Helm
  `dbGateway.redisServerTLS`) names: `require` (the default since PT2-04 of the penetration test of
  2026-11-25), `verify-full`, or `off` for servers without TLS (the password then crosses that link
  in clear, as from any Redis client without TLS). Prefer `verify-full`. With `require`, a server
  without TLS is refused: the client is told the database cannot be reached, the gateway's log says
  why.
- Every command is recorded before the server sees it (source `redis`), with credentials as
  `***` (`AUTH`, `HELLO ... AUTH`, passwords of `CONFIG SET` and `ACL SETUSER`, `MIGRATE ... AUTH`).
  Replies keep their order; a refused command is answered in its turn, and a transaction holding a
  refused command is discarded at `EXEC`. Subscriptions, `MONITOR` and RESP3 pushes are relayed.
- Refused by the gateway: another sign-in, `RESET` (it would sign in again as the default user),
  replication, `CLIENT REPLY`. Redis Cluster and Sentinel
  are not supported.
- Tested against Valkey 8.1 (`BASTION_TEST_REDIS_ADDR`, `BASTION_TEST_REDIS_PASSWORD`).

MongoDB is implemented too ([ADR-0064](../adr/0064-mongodb-gateway.md)):

- Clients connect with TLS to the gateway's MongoDB port (Compose:
  `127.0.0.1:${BASTION_MONGODB_PORT:-17017}`; Helm: `dbGateway.mongodbEnabled` with
  `dbGateway.postgresTLSSecret`) and sign in with `PLAIN` in `$external`, as
  `<user>#<account>@<asset>` with the token as the password. The console shows
  `mongosh --tls --host <host> --port <port> --authenticationMechanism PLAIN
  --authenticationDatabase '$external' --username ...` and the connection string
  (`mongodb://...?tls=true&authMechanism=PLAIN&authSource=%24external`).
- The gateway answers `hello` itself, as a standalone server: drivers stay on the gateway and do
  not reach replica set members directly, and so turn off transactions and retryable writes.
- The gateway signs in to the server as the account with SCRAM-SHA-256 (SCRAM-SHA-1 when the user
  has only that) against `admin`, over the link `BASTION_DB_MONGODB_SERVER_TLS` (Helm
  `dbGateway.mongodbServerTLS`) names: `off` (the default; SCRAM never sends the password, but
  commands and documents cross that link in clear), `require` or `verify-full`.
- Every command is recorded before the server sees it (source `mongodb`): name, database, then
  its document in relaxed Extended JSON without the fields drivers add, and its document
  sequences; the `pwd` of `createUser` and `updateUser` as `***`. A refused command is answered
  at once; a transaction holding a refused command is aborted at `commitTransaction`.
- Refused by the gateway: another sign-in, compression (`OP_COMPRESSED`), the old opcodes beyond
  the first `hello`.
- Tested against FerretDB 2 (Apache-2.0; `BASTION_TEST_MONGODB_ADDR`, `BASTION_TEST_MONGODB_USER`,
  `BASTION_TEST_MONGODB_PASSWORD`). MongoDB itself is SSPL and is not shipped.

ClickHouse goes through the MySQL proxy, on its MySQL interface ([ADR-0100](../adr/0100-clickhouse-through-its-mysql-interface.md)):
an asset of platform `clickhouse` offers `mysql` on port 9004; the gateway accepts from a server whose
greeting says `-ClickHouse` the four capabilities it lacks (multi-results, PS multi-results, session
tracking, long flag), signs in with `mysql_native_password` (a user with a double SHA-1 password), and
records and checks statements as for MySQL. Tested against ClickHouse 25.8 in CI.

SQL Server and Oracle Database are Enterprise Basic, and their protocol servers are the Enterprise
build's only ([ADR-0111](../adr/0111-no-enterprise-code-in-the-core.md)): the image
`db-gateway-enterprise`, from `bastionos-premium/enterprise/db-gateway`, which `bastionos upgrade
--edition enterprise` installs (Compose: `compose.enterprise.yaml` sets the two listeners). The
Community gateway ignores `BASTION_DB_SQLSERVER_ADDR` and `BASTION_DB_ORACLE_ADDR` with a warning,
and its SQL workbench offers neither; the control plane refuses to set an asset to them
(`EDITION_REQUIRED`), and lists those that exist. Their tests against real servers run in the
Enterprise build's CI.

SQL Server ([ADR-0065](../adr/0065-sqlserver-gateway.md)):

- Clients connect to the gateway's SQL Server port (Compose:
  `127.0.0.1:${BASTION_SQLSERVER_PORT:-11433}`; Helm: `dbGateway.sqlserverEnabled` with
  `dbGateway.postgresTLSSecret`) as `<user>#<account>@<asset>` with the token as the password.
  The console shows `sqlcmd -S 'tcp:<host>,<port>' -U '<user>#<account>@<asset>'` and an ADO.NET
  connection string (`Server=tcp:<host>,<port>;User ID=...;Encrypt=True`).
- The whole connection is encrypted, whatever the client asks: TDS 7 (TLS inside `PRELOGIN`,
  `ENCRYPT_REQ` to a client that offers only its sign-in) or TDS 8 (`Encrypt=strict`, TLS first
  with ALPN `tds/8.0`). A client's Windows and Microsoft Entra sign-ins, a change of password,
  MARS are refused.
- An account named `DOMAIN\user` is a Windows account: the gateway signs in to the server with
  NTLMv2 bound to the TLS link (channel binding, for Extended Protection) and refuses a server that
  offers only NTLMv1 ([ADR-0099](../adr/0099-sqlserver-windows-accounts.md)). Kerberos is not used.
- The gateway signs in to the server with the account's `LOGIN7` always over TLS
  (`BASTION_DB_SERVER_TLS`: `verify-full` verifies the certificate, `prefer` and `require` do
  not); a server without TLS, or that redirects the client, is refused.
- Every request is recorded before the server sees it (source `sql`): batches as their text, the
  T-SQL of `sp_executesql` and prepared statements with their values, other procedures as `EXEC` with credentials
  as `***`, and `BEGIN`/`COMMIT`/`ROLLBACK TRANSACTION`. Command policies read T-SQL
  (statements split at `;` and line breaks). A refused request gets error 229; attention
  (cancellation) and bulk load data are relayed.
- Tested with go-mssqldb through the gateway to a TDS server in the tests, and to SQL Server
  2022 Developer in CI (`BASTION_TEST_SQLSERVER_URL`, an administrator's `sqlserver://` URL):
  TDS 7 and 8, parameters, prepared statements, transactions, refusals, attention.

Oracle Database thin clients ([ADR-0110](../adr/0110-native-oracle-clients.md)):

- The console issues a token for an Oracle account with the database's service name
  (`oracle_service`, for example `FREEPDB1`) and gives a service name of its own,
  `bastion_…`, which routes. Clients connect over TCPS to the gateway's Oracle port (Compose:
  `127.0.0.1:${BASTION_ORACLE_PORT:-12484}`; Helm: `dbGateway.oracleEnabled` with
  `dbGateway.postgresTLSSecret`) with the token as the password; the user name is ignored. The
  console shows the EZConnect address and the JDBC URL
  (`jdbc:oracle:thin:@tcps://<host>:<port>/bastion_…`).
- The gateway runs O5LOGON with the client (the token's 12C verifier, kept while the token
  lives) and with the server (the account's password from OpenBao, long passwords announced).
  OCI clients (SQL\*Plus) and Oracle native network encryption are refused.
- Every call is read whole before it goes on; statements are checked and recorded (source
  `sql`, Oracle dialect); a refusal is ORA-01031 and the session goes on. Unknown functions are
  refused. Bind values are not recorded.
- Tested with go-ora (`BASTION_TEST_ORACLE_URL`, Oracle Free 23ai), python-oracledb and JDBC
  thin (ojdbc11): batches, CLOBs, PL/SQL, `RETURNING`, refusals.

Kubernetes clusters go through the same gateway ([ADR-0072](../adr/0072-kubernetes-gateway.md)):

- An asset of platform Kubernetes offers the protocol `kubernetes` (port 6443) at the API
  server's address. Its accounts have the credential type `token`: a bearer token, usually a
  service account's (`kubectl create token`, or the token of a service account's secret), and
  optionally the PEM certificate of the cluster's authority (`ca.crt`). The gateway always
  verifies the API server's certificate for the asset's address, against that authority or the
  system's roots. What an account may do is the cluster's RBAC for it.
- The console's databases page lists the cluster accounts the user may open; a token is shown
  once inside a kubeconfig to download, whose server is
  `https://<host>:<port>/clusters/<user>%23<account>%40<asset>` (Compose:
  `127.0.0.1:${BASTION_KUBERNETES_PORT:-16443}`; Helm: `dbGateway.kubernetesEnabled` with
  `dbGateway.postgresTLSSecret`, `dbGateway.service.publicKubernetesPort`). The gateway's
  authority goes into the kubeconfig when the control plane has it (`BASTION_DB_PUBLIC_CA_FILE`;
  Helm `dbGateway.service.publicCAConfigMap`, key `ca.crt`; Compose mounts the gateway's own
  certificate, made by the installer for `BASTION_DB_PUBLIC_HOST`, else the host of
  `BASTION_PUBLIC_URL`). kubectl, k9s and Lens use the kubeconfig as is. After changing that
  name, or `.secrets/db-listener-tls/cert.pem` for a certificate of your own (never replaced),
  run `sudo bastionos apply`.
- The requests of a token from one address are one connection, decided and audited at the first
  one, ended after 5 minutes without a request, at the end of its access, or by an administrator's
  termination, which closes its watches and `exec` streams at once.
- Every request is recorded before the cluster sees it (source `kubernetes`) in a kubectl-like
  form: `get pods -n prod -l app=web`, `delete deployments.apps/web -n prod`,
  `exec pods/web-1 -n prod -c app -- sh -c 'id'`, `logs pods/web-1 -n prod -f`,
  `get --raw /version`. Bodies (manifests, patches) are not recorded. A watch is recorded once.
  Command policies read that form, and the command of an `exec` also as a shell line.
- Refused by the gateway, whatever RBAC allows: `port-forward`, the API server's `proxy`
  subresources, any `Impersonate-*` header. The user's token never reaches the cluster: the
  gateway sends the account's. The streams of `exec` and `attach` are recorded like SSH sessions
  ([ADR-0084](../adr/0084-kubernetes-stream-recording.md)): one terminal recording per stream, what the
  container prints and the terminal's sizes, replayed from the connection's recordings; over WebSocket only
  (kubectl 1.30 or later), a stream that cannot be recorded refused. Without object storage and with
  `BASTION_SESSION_RECORDING=auto`, they are relayed unrecorded.
- Tested with kubectl against a kind cluster (`scripts/kube-gateway-kind.sh`, in the HA drills'
  workflow): reads, exec, a refused exec, refused impersonation and port-forward, RBAC refusals.

Each execution of a prepared statement is a record of its own, made before the server gets it
([ADR-0068](../adr/0068-recorded-executions-of-prepared-statements.md)): the statement's text,
then `-- parameters: $1 = 42, $2 = 'it''s'` (PostgreSQL `Bind`, MySQL and MariaDB
`COM_STMT_EXECUTE`, SQL Server `sp_executesql`, `sp_prepexec`, cursors, and `sp_execute` on a
handle as `EXEC sp_execute <handle>`). Each value is kept up to 256 bytes (binary values in
hexadecimal), the values of a statement naming a credential, and SQL Server parameters named
like one, as `***`. `BASTION_DB_RECORD_PARAMETERS=off` (Helm `dbGateway.recordParameters`)
records how many values, not which. An execution that cannot be recorded is refused; on
PostgreSQL the connection ends. Each execution costs a recorded statement (one event of the
organization's audit chain).

Command policies ([COMMAND-POLICIES](COMMAND-POLICIES.md)) apply to the statements of all
protocols: a refused statement never reaches the server, the client gets an error naming the
policy, and the session goes on.

Not yet: pinning of servers' certificates, or per-database authorities under a customer's own PKI.


## Password rotation (ADR-0139)

The gateway changes the passwords of PostgreSQL, MySQL, MariaDB and MongoDB accounts (SQL Server
in the Enterprise build) that a Secrets Autopilot schedule rotates: `BASTION_DB_ROTATION_WORKERS`
claimers (default 2, 0 turns rotation off) take them from the control plane, sign in as the
account over the same link as a session, change its own password and sign in with the new one.
See `docs/features/PASSWORD-ROTATION.md` §11.
