# ADR-0032: PostgreSQL through the database gateway, opened with a connection token

- Status: Accepted (2026-11-18)
- Date: 2026-11-18
- Builds on: [ADR-0005](0005-gateway-authorization.md), [ADR-0024](0024-policy-actions.md), [ADR-0025](0025-command-records.md), [ADR-0028](0028-reusable-accounts.md)

## Context

P2 starts with native database access (docs/features/DATABASE-GATEWAY.md):
psql, pgAdmin, DBeaver and drivers connect to the database gateway as if
it were the server; the gateway decides with the control plane, injects
the account's credential and relays. The SSH gateway already does this for
SSH: same access policies, connections, heartbeats, termination and
command records. Two things differ.

- **Authentication.** The PostgreSQL protocol asks for one password, once.
  There is no second exchange for a TOTP code, and users of an identity
  provider (ADR-0031) have no BastionOS password at all.
- **Content.** Result sets are customer data. Statements may hold secrets
  and personal data too.

## Decision

- **A connection token is the password.** In the console, a signed-in
  user (second factor complete) asks for a token for one account of an
  asset that offers `postgresql`: `POST /orgs/{org}/database-tokens
  {asset, account, ttl_minutes}`. The console's Databases page lists the
  accounts the user may open (`GET /orgs/{org}/my-targets?protocol=postgresql`)
  and shows the token once, with the gateway's address and a `psql` command. The access decision is checked then, so the
  console can say at once that access is refused. The token is `bdt_`,
  the organization ID and 32 random bytes, base64url; only the SHA-256 of
  the random part is stored (tenant table `database_tokens`, RLS), with
  the user, the account and the expiry. Validity: 1 hour to 24 hours,
  8 by default. It may be used for many connections until it expires,
  because clients open several (pools, DBeaver's metadata connection);
  each connection is decided again, audited, from the client's own address
  at that moment. The user lists and revokes their tokens; a disabled user
  or a removed member makes them worthless at the next connection.
  What revokes all of a user's console sessions (a password reset, a
  second-factor reset, disabling the user) revokes their tokens too, in
  the same transaction, and deletes their terminal tickets not yet
  redeemed: a token minted from a stolen session does not outlive it.
  BastionOS passwords are never accepted by the database gateway: no
  password guessing on a new port, the second factor is never skipped, and
  single sign-on users are served the same way.
- **Who and where, in the user name.** The client's `user` is
  `<user>#<account>@<asset>`, the syntax of the SSH gateway; the console
  shows it ready to copy, with host, port and token. It must match the
  token: a token cannot be replayed against another account. The client's
  `database` is passed to the server unchanged.
- **TLS is mandatory from the client.** The gateway answers `S` to
  `SSLRequest` with its own certificate (`BASTION_DB_TLS_CERT_FILE`,
  `BASTION_DB_TLS_KEY_FILE`) and refuses a startup in clear text with a
  PostgreSQL error the client shows. `GSSENCRequest` is answered `N`.
- **The gateway authenticates to the server** with the account's password,
  unwrapped from OpenBao as for SSH (ADR-0005), with SCRAM-SHA-256, MD5 or,
  only over TLS whose certificate was verified, a clear-text password. The
  link to servers follows `BASTION_DB_SERVER_TLS`, named after libpq's
  `sslmode`: `prefer` (the default: TLS when the server offers it, the
  certificate not verified), `require` (no server without TLS) or
  `verify-full` (the certificate must chain to `BASTION_DB_SERVER_CA_FILE`,
  or the system's roots, for the asset's address).
  The client never sees the account's password.
- **Relay.** After the server's `ReadyForQuery`, bytes go both ways
  unchanged, so prepared statements, transactions, `COPY`, notifications
  and every driver keep working. The gateway reads the client's messages
  as they pass: the text of `Query` and of `Parse` is reported as command
  records (ADR-0025), cut at 4 KiB, with the asset and account; results are
  neither read nor recorded. A password in a statement (the literal after
  `PASSWORD`, a connection string's `password=`, a URI's password) is
  recorded as `***` and the record marked redacted. `BackendKeyData` is
  replaced by the gateway's own key, so a `CancelRequest`, which arrives on
  a new connection, is matched to its session and forwarded to the right
  server. Keys live in the replica that holds the session: the Helm
  Service uses `sessionAffinity: ClientIP` so that a client's cancel
  reaches that replica.
- **Same life as an SSH connection.** `POST /internal/v1/gateway/database
  {token, user, client_address}` decides (protocol `postgresql`, action
  `connect`) and returns the grant; the gateway then reports start,
  heartbeats and end. An administrator's termination closes both sides at
  the next heartbeat. The listener is `BASTION_DB_POSTGRES_ADDR`; Compose
  publishes it on `127.0.0.1:${BASTION_PG_PORT:-15432}`.

## Alternatives considered

- **BastionOS password, with the TOTP code appended** (`secret:123456`):
  fragile in clients that save the password, impossible for single sign-on
  users, and a password-guessing target on a new port.
- **A token per connection, valid seconds** (like terminal tickets): every
  client opens several connections, often minutes apart.
- **Tokens tied to the console session**: closing the browser would cut a
  DBeaver user's work.
- **Recording result sets**: they are the customer's data; the volume and
  the exposure are not worth it. Statements say what was done.
- **Parsing SQL to allow or forbid statements**: no reliable guarantee
  (docs/features/DATABASE-GATEWAY.md); native database privileges stay the
  control. Statement policies come with command control later in P2.

## Consequences

- A token is a bearer secret for its lifetime, kept by the client (DBeaver
  stores it). The short default, the per-connection decision and
  revocation bound the risk; the list of tokens shows what is out.
- Statement text is recorded as is, apart from the password patterns
  above, as SSH command lines are. Redaction is a courtesy, not a
  guarantee: SQL can build a secret in ways no pattern sees. Fuller
  redaction and per-organization switches belong with command control
  later in P2.
- A cancel request that reaches another replica (no client affinity, a
  client behind changing addresses) is dropped, as for a server that does
  not know the key. Sharing cancel keys between replicas can come with
  high availability later in P2.
- Server certificates are verified only in `verify-full`, with one set of
  roots for the gateway. `prefer` stays the default so that servers with
  self-signed certificates keep working; per-asset roots or pinning on
  first use, as for SSH host keys, can come later.
- MySQL and MariaDB follow with the same tokens and life cycle.
