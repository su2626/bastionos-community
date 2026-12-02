# ADR-0064: MongoDB through the database gateway

- Status: Accepted (2026-11-20)
- Date: 2026-11-20
- Builds on: [ADR-0032](0032-postgresql-gateway.md) (PostgreSQL),
  [ADR-0034](0034-command-policies.md) (command policies),
  [ADR-0049](0049-database-gateway-replicas.md) (no unrecorded statement),
  [ADR-0060](0060-redis-gateway.md) (Redis and Valkey)

## Context

After Redis and Valkey, P3 brings MongoDB to the database gateway
(docs/features/DATABASE-GATEWAY.md): `mongosh`, Compass, DBeaver and the
official drivers. Its wire protocol differs from the others in ways that
matter for a relay.

- **Every command is one BSON document** in an `OP_MSG` (MongoDB 3.6 and
  later), with optional document sequences (the documents of an
  `insert`). Older drivers send their first `hello` as `OP_QUERY`.
- **Replies are matched by `requestID`**, not by position; a command sent
  with the `moreToCome` flag gets no reply.
- **Drivers discover the topology.** Their first `hello` tells them
  whether the server is a standalone, a replica set member or a router;
  a replica set reply names the other members, which drivers then reach
  directly. Drivers also keep a monitoring connection that never signs in.
- **Sign-in is SASL inside commands**: `saslStart` and `saslContinue`,
  SCRAM-SHA-256 (or SCRAM-SHA-1) by default, `PLAIN` against `$external`
  for LDAP. SCRAM never sends the password.
- **Transactions live on the server**, keyed by the session (`lsid`) and
  `txnNumber`, and end with `commitTransaction` or `abortTransaction`.
- MongoDB itself is under SSPL, which this project does not take in.

## Decision

- **Same tokens, same life.** A token is issued for any account of an asset
  offering `mongodb` (the built-in platform "MongoDB", port 27017), as for
  the other protocols: user name `<user>#<account>@<asset>`, each
  connection decided (protocol `mongodb`, action `connect`), audited,
  reported by heartbeats and ended by an administrator's termination. The
  console's Databases page shows
  `mongosh --tls --host <host> --port <port> --authenticationMechanism PLAIN
  --authenticationDatabase '$external' --username '<user>#<account>@<asset>'`,
  which asks for the token, and the connection string without it for
  Compass and drivers.
- **The listener** is `BASTION_DB_MONGODB_ADDR` with the certificate of the
  other listeners. Compose publishes it on
  `127.0.0.1:${BASTION_MONGODB_PORT:-17017}`; Helm opens it with
  `dbGateway.postgresTLSSecret` unless `dbGateway.mongodbEnabled` is false.
  The console shows `BASTION_DB_PUBLIC_MONGODB_PORT` (Helm
  `dbGateway.service.publicMongoDBPort`, default the service's
  `mongodbPort`).
- **TLS is mandatory from the client, and the token is the password of
  `PLAIN` in `$external`.** `PLAIN` is the only SASL mechanism that hands
  the gateway the token itself; TLS protects it. A client without TLS gets
  one error, in a server's own terms, telling it to use `--tls`, and the
  connection ends. A client that tries SCRAM or another database is told
  how to sign in. A token refused ends the connection.
- **Before sign-in** the gateway answers `hello` (and `isMaster`) itself,
  as a standalone server (wire version 17, MongoDB 6.0's), as often as the
  client asks, because a driver's monitoring connection never signs in.
  `ping` and `endSessions` are answered `ok`; any other command gets
  `Unauthorized`. At most 16 commands other than `hello`, of at most
  64 KiB, within one minute.
- **Signing in to the server** with the account's password from OpenBao:
  SCRAM-SHA-256, or SCRAM-SHA-1 when the user has only that, against
  `admin`; the server's proof is checked. The client's driver metadata goes
  on in the gateway's `hello`. A server older than MongoDB 3.6 is refused.
  The link follows `BASTION_DB_MONGODB_SERVER_TLS` (Helm
  `dbGateway.mongodbServerTLS`): `off` (the default; SCRAM never sends the
  password), `require` (TLS, not verified) or `verify-full` (verified for
  the asset's address, with `BASTION_DB_SERVER_CA_FILE` or the system's
  roots). A setting of its own, as for Redis: a MongoDB server speaks TLS
  on its port or not at all.
- **The client sees a standalone server.** After sign-in, `hello` is the
  server's reply without its topology (`setName`, `hosts`, `primary`,
  `me`, `topologyVersion`, compression and the like), so that drivers stay
  on the gateway rather than reach the members of a replica set directly.
- **Commands.** Each `OP_MSG` is read whole (at most 48 MB) and checked as
  BSON. Its command is recorded before the server sees it (source
  `mongodb`, migration 0054): its name, its database, then its document in
  relaxed Extended JSON without the fields every driver adds (`$db`,
  `lsid`, `$clusterTime`, `txnNumber`...) and its document sequences, cut
  at 4 KiB:
  `find shop {"find": "orders", "filter": {"status": "open"}}`. The `pwd`
  of `createUser` and `updateUser` is recorded as `***`; documents are
  recorded as they are. A command that cannot be recorded is refused
  (ADR-0049). The message itself is relayed unchanged.
- **Command policies** (ADR-0034) apply with the protocol `mongodb`,
  matched against that text as a whole. A refused command never reaches
  the server; the client gets `Unauthorized` with
  `command refused by the BastionOS policy "<name>"`, at once, under its
  own `requestID`, and nothing when it asked for no reply.
- **Transactions.** When a command of a transaction is refused, the
  gateway at once sends an `abortTransaction` of its own to the server
  (its reply is dropped), since a session is not bound to one connection
  and a commit could come from another. It also sends `abortTransaction`
  in place of the client's `commitTransaction` on that connection, and the
  client gets an error saying why: the other commands are not committed
  without the refused one.
- **Never relayed**, answered by the gateway: another sign-in
  (`saslStart`, `saslContinue`, `authenticate`, `logout`, the old
  `copydb` sign-ins), `OP_COMPRESSED` (the gateway offers no compression)
  and the opcodes older than `OP_MSG` beyond the first `hello`; these end
  the connection as a protocol violation.

## Alternatives considered

- **SCRAM between the client and the gateway**: the gateway would need the
  token in a form SCRAM can check (salted and stored per token), and
  drivers would cache SCRAM keys per user name. `PLAIN` over mandatory TLS
  is what MongoDB itself uses for LDAP.
- **Exposing the replica set**: drivers would connect to its members
  directly, around the gateway. The gateway relays to the asset's address;
  a replica set is reached through the member the asset names.
- **Forwarding bytes after sign-in**: no record and no command policy,
  which the database gateway promises for every protocol.
- **Compression**: it would hide commands from the gateway, or make it
  decompress and compress again for little gain on an operator's link.

## Consequences

- Each command costs a call to the control plane before it runs. The
  gateway suits people and their tools, not an application's traffic.
- Because the gateway presents a standalone server, drivers turn off
  transactions and retryable writes: `mongosh` and Compass work as usual,
  but an application relying on transactions should not go through it.
  Commands sent by hand with `lsid` and `txnNumber` still run.
- Command policies read the command as text: `$where`, `$function` and
  aggregation stages can do more than their name says. The account's
  roles on the server are the real limit; policies are defense in depth.
- BastionOS ships no MongoDB server. Its tests run against FerretDB 2
  (Apache-2.0), which speaks the same protocol over PostgreSQL but has no
  transactions; the transaction rule is tested at the wire level.
- Not done: sharded clusters behind `mongos` beyond the one the asset
  names, Kerberos, X.509 and LDAP sign-ins to the server, compression,
  client-side field level encryption (its documents are relayed but not
  read), per-asset roots or pinning of servers' certificates.
