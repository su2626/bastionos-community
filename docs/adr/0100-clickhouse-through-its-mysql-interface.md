# ADR-0100: ClickHouse through its MySQL interface

- Status: Accepted (2026-11-25)
- Date: 2026-11-25
- Builds on: [ADR-0033](0033-mysql-gateway.md) (MySQL and MariaDB through
  the database gateway), [ADR-0073](0073-sql-workbench.md) (SQL workbench)

## Context

JumpServer Enterprise lists ClickHouse among its databases; BastionOS had no
way to reach it (comparison of 2026-11-25). ClickHouse speaks its own
native protocol (port 9000) and HTTP (8123), and also the MySQL wire
protocol on port 9004, which the mysql CLI, DBeaver's MySQL driver and the
JDBC/ODBC MySQL drivers use. The database gateway already relays MySQL with
records and command policies.

The gateway refused ClickHouse's MySQL interface: its greeting lacks
capabilities the gateway gives every client (`CLIENT_MULTI_RESULTS`,
`CLIENT_PS_MULTI_RESULTS`, `CLIENT_SESSION_TRACK`, `CLIENT_LONG_FLAG`), and
the gateway requires a server to have each capability that changes the
wire, so that the session relayed after sign-in reads the same on both
sides.

## Decision

- **A built-in platform `clickhouse`**, category database, protocol `mysql`
  on port 9004. Connections, tokens, records, command policies, the SQL
  workbench and live termination are the MySQL ones.
- **The gateway tolerates the four missing capabilities from a server whose
  greeting names itself `…-ClickHouse`**, and only from it. Their absence
  changes nothing ClickHouse sends: one result set per query, no session
  state in OK packets (whose info is empty, read the same with or without
  session tracking), column flags on two bytes as Protocol 4.1 has them
  anyway. Every other capability check stays.
- **Sign-in**: `mysql_native_password`, which ClickHouse offers to users
  whose password is stored as a double SHA-1
  (`password_double_sha1_hex`, or `IDENTIFIED WITH double_sha1_password`).
  Users with a SHA-256 password are signed in with `mysql_clear_password`,
  which the gateway sends only over verified TLS (ADR-0033), so a
  ClickHouse with TLS on its MySQL port and `BASTION_DB_SERVER_TLS=
  verify-full`.
- **Edition: Community.** The platform only names a MySQL server on another
  port; gating it would be a label, not a control.

## Consequences

- The mysql CLI 8.4, go-sql-driver (the workbench's driver) and the SQL
  workbench were run against ClickHouse 25.8 through the gateway: queries,
  DDL, inserts, errors, refusals by command policy. CI runs the gateway and
  workbench tests against ClickHouse 25.8 (`BASTION_TEST_CLICKHOUSE_URL`).
- Server-side prepared statements are partial in ClickHouse's MySQL
  interface: clients that prepare on the server (some JDBC settings) may
  fail where an interpolating client works. The workbench's graphical
  schema browser was not checked against ClickHouse.
- ClickHouse's native protocol and HTTP are not relayed; clickhouse-client
  in native mode cannot go through the gateway.
