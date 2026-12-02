# ADR-0060: Redis and Valkey through the database gateway

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0032](0032-postgresql-gateway.md) (PostgreSQL),
  [ADR-0033](0033-mysql-gateway.md) (MySQL and MariaDB),
  [ADR-0034](0034-command-policies.md) (command policies),
  [ADR-0049](0049-database-gateway-replicas.md) (no unrecorded statement)

## Context

P3 opens the next protocols of the database gateway
(docs/features/DATABASE-GATEWAY.md), Redis and Valkey first: `redis-cli`,
`valkey-cli`, RedisInsight and the drivers of operators' scripts. Their
protocol, RESP, differs from SQL ones in ways that matter for a relay.

- **The password is always sent as is**: `AUTH [user] password`, or
  `HELLO <proto> AUTH user password`. There is no challenge.
- **There is no STARTTLS.** A server speaks TLS on its port or does not;
  the gateway cannot prefer TLS as it does for PostgreSQL and MySQL.
- **Clients pipeline.** They send many commands before reading any reply,
  and they read the replies by position. A command the gateway refuses
  must be answered in its turn among the server's replies.
- **Some replies answer no command**: messages of subscribed channels,
  `MONITOR`'s feed, RESP3 pushes (client-side caching).
- **Transactions are queued by the server**: `MULTI`, then commands
  answered `QUEUED`, then `EXEC` runs them all.

## Decision

- **Same tokens, same life.** A token is issued for any account of an asset
  offering `redis` (the built-in platform "Redis / Valkey", port 6379),
  as for `postgresql` and `mysql`: user name `<user>#<account>@<asset>`,
  each connection decided (protocol `redis`, action `connect`), audited,
  reported by heartbeats and ended by an administrator's termination. The
  console's Databases page lists Redis accounts with the others and shows
  `redis-cli --tls -h <host> -p <port> --user '<user>#<account>@<asset>'
  --askpass`, so that the token is typed rather than kept in the shell's
  history.
- **The listener** is `BASTION_DB_REDIS_ADDR` with the certificate of the
  other listeners. Compose publishes it on
  `127.0.0.1:${BASTION_REDIS_PORT:-16379}`; Helm opens it with
  `dbGateway.postgresTLSSecret` unless `dbGateway.redisEnabled` is false.
  The console shows `BASTION_DB_PUBLIC_REDIS_PORT` (Helm
  `dbGateway.service.publicRedisPort`, default the service's `redisPort`).
- **TLS is mandatory from the client, and the token travels inside it.** A
  client that does not start with a TLS handshake gets one error line
  telling it to use `--tls`, and the connection ends. Until it signs in,
  a client gets `NOAUTH` for any command but `AUTH <user> <token>`,
  `HELLO <2|3> AUTH <user> <token> [SETNAME <name>]` and `QUIT`, at most
  16 commands of at most 64 KiB, within one minute. A token refused ends
  the connection (`WRONGPASS`, without saying why).
- **Signing in to the server** with the account's password from OpenBao,
  the way the client signed in: `AUTH <account> <password>`, or `HELLO`
  with the client's protocol version and name, whose reply the client
  gets. Accounts are ACL users (Redis 6 and later, Valkey); a server with
  only `requirepass` uses the account `default`. The link follows
  `BASTION_DB_REDIS_SERVER_TLS` (Helm `dbGateway.redisServerTLS`): `off`
  (no TLS, as Redis's own default), `require` (TLS, not verified; the
  default since 2026-11-25, PT2-04 of
  [the second penetration test](../security/PENTEST-2026-11-25.md), so
  that `AUTH` never crosses a link in clear unless chosen) or
  `verify-full` (verified for the asset's address, with
  `BASTION_DB_SERVER_CA_FILE` or the system's roots). It is a setting of
  its own because Redis cannot negotiate TLS: `BASTION_DB_SERVER_TLS=prefer`
  would mean nothing for it.
- **Commands.** The gateway reads each command whole (arrays of bulk
  strings, or inline commands as `telnet` sends them), at most 64 MB;
  a larger one ends the connection. It records the command before the
  server sees it, as for SQL (source `redis`, migration 0050): the name in
  capitals, then the arguments, quoted as `redis-cli` quotes them when
  they hold blanks, quotes or bytes that are not printable, cut at 4 KiB.
  Credentials are recorded as `***`: `AUTH`'s, `HELLO`'s `AUTH`, the
  passwords of `CONFIG SET` (`requirepass`, `masterauth`, `primaryauth`,
  the TLS key passphrases), the passwords and hashes of `ACL SETUSER`,
  and `MIGRATE`'s `AUTH` and `AUTH2`. Values written with `SET` and the
  like are recorded as they are. A command that cannot be recorded is
  refused (ADR-0049).
- **Command policies** (ADR-0034) apply with the protocol `redis`, matched
  against that text as a whole (a Redis command has no parts, unlike a
  shell line or SQL). A refused command never reaches the server; the
  client gets `NOPERM command refused by the BastionOS policy "<name>"`.
- **Replies stay in order.** The server's replies are copied unchanged,
  reply by reply; a refusal is written in its turn, after the replies of
  the commands sent before it. RESP3 pushes go to the client as they come.
  After `SUBSCRIBE`, `PSUBSCRIBE`, `SSUBSCRIBE` or `MONITOR`, whatever the
  server sends is copied as it comes, and a refusal goes out between two
  whole replies.
- **Transactions.** A command refused between `MULTI` and `EXEC` makes
  the gateway send `DISCARD` in place of the client's `EXEC`, whose reply
  is `EXECABORT`, as Redis answers a transaction with a command it could
  not queue: the other commands do not run without the refused one.
- **Never relayed**, answered by the gateway: `AUTH` and `HELLO ... AUTH`
  after sign-in (another account would bypass the decision), `RESET`
  (it signs the connection in again as the server's default user when
  that user needs no password), replication
  (`SYNC`, `PSYNC`, `REPLCONF`, `REPLICAOF`, `SLAVEOF`), and
  `CLIENT REPLY`, which would leave the server's replies out of step with
  the commands.

## Alternatives considered

- **Sending the account's password only over a verified link**, as for
  MySQL's clear-text methods (ADR-0033): most Redis servers have no TLS,
  and every client sends them its password in clear anyway. The gateway
  follows the operator's setting instead, `off` by default, and the
  documentation recommends `verify-full` wherever the servers have TLS.
- **Forwarding bytes after sign-in without reading commands**: no record
  and no command policy, which the database gateway promises for every
  protocol.
- **A Lua script returning the refusal** (`EVAL` with `redis.error_reply`)
  to keep replies in order: `EVAL` may be denied to the account, and the
  refusal would run on the server.
- **Supporting Redis Cluster**: its redirections (`MOVED`, `ASK`) name
  nodes that clients would then reach directly, around the gateway.

## Consequences

- Each command costs a call to the control plane before it runs, as each
  SQL statement does. The gateway suits people and their tools, not an
  application's traffic.
- With `off`, the account's password crosses the link from the gateway to
  the server in clear, as it does from any Redis client without TLS.
  Question for the product owner: refuse `off` for accounts marked
  privileged, or keep it as the operator's choice.
- Command policies read Redis commands as text: `EVAL` and `FUNCTION`
  scripts can run any command without naming it. The account's ACL on the
  server is the real limit; policies are defense in depth, as for SQL.
- While a client is subscribed or monitoring, a refusal can reach it
  before a message the server sent just before it.
- BastionOS ships no Redis server. Its tests run against Valkey 8.1
  (BSD-3-Clause); recent Redis releases are under licences this project
  does not take in (docs/legal/THIRD-PARTY-LICENSES.md), but the gateway
  speaks the same protocol to them.
- Not done: Redis Cluster, Sentinel discovery, per-asset roots or pinning
  of servers' certificates, `CLIENT REPLY`.
