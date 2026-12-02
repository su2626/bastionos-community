# ADR-0033: MySQL and MariaDB through the database gateway

- Status: Accepted (2026-11-18)
- Date: 2026-11-18
- Builds on: [ADR-0032](0032-postgresql-gateway.md)

## Context

ADR-0032 opened PostgreSQL to native clients through the database gateway
with a connection token as the password. MySQL and MariaDB come next
(docs/features/DATABASE-GATEWAY.md): the `mysql` and `mariadb` clients,
DBeaver, MySQL Workbench and drivers. Their protocol differs in three ways
that matter.

- **The password is never sent as is** by default: the client answers a
  challenge (`mysql_native_password`, `caching_sha2_password`). The gateway
  needs the token itself.
- **Capabilities are negotiated** between the client and the server, and
  they change how results are encoded. The gateway speaks to the client
  before it knows the server.
- **There is no cancel request**: a client cancels a query with
  `KILL QUERY <id>` on a new connection, where `<id>` is the connection ID
  the server gave it in its greeting.

## Decision

- **Same tokens, same life.** A token is issued for any account of an asset
  offering `mysql` (platforms MySQL and MariaDB), exactly as for
  `postgresql`: `POST /orgs/{org}/database-tokens`, user name
  `<user>#<account>@<asset>`, each connection decided (protocol `mysql`,
  action `connect`), audited, reported by heartbeats and ended by an
  administrator's termination. `POST /internal/v1/gateway/database` takes
  `protocol: mysql`; an account opens only through its asset's own
  protocol. The console's Databases page lists both protocols
  (`GET /my-targets?protocol=mysql`) and shows a `mysql` command.
- **The listener** is `BASTION_DB_MYSQL_ADDR` with the same certificate as
  PostgreSQL's; Compose publishes it on `127.0.0.1:${BASTION_MYSQL_PORT:-13306}`,
  Helm opens it with `dbGateway.postgresTLSSecret` unless
  `dbGateway.mysqlEnabled` is false. The console shows
  `BASTION_DB_PUBLIC_MYSQL_PORT` (Helm `dbGateway.service.publicMySQLPort`,
  default the service's `mysqlPort`).
- **TLS is mandatory from the client, and the token travels inside it.**
  The gateway greets as `8.0.40-BastionOS`, offering TLS and
  `caching_sha2_password`. A client that does not switch to TLS gets
  error 3159. Inside TLS the gateway asks for the password itself:
  `caching_sha2_password`'s full authentication (MySQL clients send it in
  clear inside TLS), `mysql_clear_password` when the client chose it, and
  a switch to `mysql_clear_password` for a client that offered another
  plugin (the MariaDB client).
- **Capabilities the server must share.** The gateway offers a fixed set
  that MySQL 5.7 and later and MariaDB 10.4 and later all have, without
  compression, query attributes or optional metadata. It signs in to the
  server with the client's capabilities, character set, database and
  connection attributes; a server lacking one that changes the encoding
  (`DEPRECATE_EOF`, `SESSION_TRACK`, multi-results) is refused rather than
  relayed wrongly. After the server's OK, bytes go both ways unchanged.
- **Signing in to the server** with the account's password from OpenBao:
  `mysql_native_password` and `caching_sha2_password`'s fast path answer a
  challenge and are used over any link. The password itself
  (`caching_sha2_password`'s full authentication when the server has not
  cached it, `mysql_clear_password`) is sent only over TLS whose
  certificate was verified (`BASTION_DB_SERVER_TLS=verify-full`), as for
  PostgreSQL's clear-text method. Other plugins (`client_ed25519`,
  `sha256_password`) are refused with their name. The link follows
  `BASTION_DB_SERVER_TLS` as for PostgreSQL.
- **Statements.** At the start of each command the gateway reads
  `COM_QUERY`, `COM_STMT_PREPARE` and `COM_INIT_DB` (recorded as
  ``USE `db` ``) and records them as for PostgreSQL, cut at 4 KiB, with
  passwords redacted: besides ADR-0032's patterns, `IDENTIFIED [WITH
  plugin] BY '...'`, `PASSWORD('...')`, `SET PASSWORD ... = '...'` and
  `*_PASSWORD = '...'`. Literals are read as each server reads them, so
  that a redaction never crosses the end of one: in MySQL, `'...'` and
  `"..."` with backslash escapes (the default `sql_mode`); in PostgreSQL,
  `'...'` without them, `E'...'` and dollar quotes.
  Packets inside a command (`LOAD DATA LOCAL` contents, long packets)
  pass untouched. `COM_CHANGE_USER` is refused (another account would
  bypass the decision), and so are replication commands.
- **KILL.** The client is given the gateway's own connection ID. A
  `KILL [QUERY | CONNECTION] <id>` whose ID is a session the same replica
  holds, for the same account on the same server, is rewritten to the
  server's thread ID; any other KILL goes to the server unchanged, where
  the account's own privileges apply. The recorded statement is the
  client's.

## Alternatives considered

- **Only `mysql_clear_password`**: the `mysql` client refuses it without
  `--enable-cleartext-plugin`, and many drivers need an option.
- **Connecting to the server before authenticating the client**, to copy
  its greeting and capabilities: the server is only known from the token,
  and an unauthenticated client must not reach it.
- **The RSA key exchange of `caching_sha2_password` over an unverified
  link**: the server's key is not verified either, so a party in the
  middle reads the password as with clear text.

## Consequences

- With MySQL 8.4 and 9 (`caching_sha2_password` by default), the gateway
  signs in through the fast path, which needs the server to have cached
  the account's password: after a server restart, a `FLUSH PRIVILEGES` or
  a password change, the first sign-in needs the password itself, so
  `verify-full` with a certificate for the server's address, or an account
  on `mysql_native_password`, or one direct sign-in to fill the cache.
  The product owner chose on 2026-11-19 to keep this refusal: the password
  is never sent over an unverified link.
- Redaction reads MySQL literals with backslash escapes; a server whose
  `sql_mode` holds `NO_BACKSLASH_ESCAPES` reads `'a\'` as a whole literal,
  so a redaction may then stop short. Following each session's `sql_mode`
  can come with command control.
- Clients see the version `8.0.40-BastionOS` in the greeting;
  `SELECT VERSION()` answers the server's own.
- The MariaDB client verifies the server's certificate by default since
  11.4: the gateway's certificate must be trusted, or the client told not
  to verify it.
- A KILL from a client that reconnected through another replica is not
  rewritten, as for PostgreSQL's cancel requests (ADR-0032).
