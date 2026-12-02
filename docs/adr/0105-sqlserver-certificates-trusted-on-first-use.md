# ADR-0105: SQL Server certificates trusted on first use, then required

- Status: Accepted
- Date: 2026-11-25
- Amends: [ADR-0065](0065-sqlserver-gateway.md) (SQL Server through the
  database gateway), which did not check the server's certificate outside
  `verify-full`
- Builds on: [ADR-0083](0083-rdp-certificates-trusted-on-first-use.md)
  (RDP certificates trusted on first use)
- Found by: the penetration test of 2026-11-25, PT2-03
  ([PENTEST-2026-11-25](../security/PENTEST-2026-11-25.md))

## Context

SQL Server has no challenge at sign-in: `LOGIN7` carries the account's
password, barely obfuscated. The gateway always wraps it in TLS
(ADR-0065), but with `BASTION_DB_SERVER_TLS` at `prefer` (the default) or
`require` it did not check the server's certificate. Anyone between the
database gateway and SQL Server (ARP or DNS spoofing on the server's
network, a compromised router) could answer the TLS handshake with a
certificate of its own, read `LOGIN7` and take the password of a
privileged account kept in OpenBao, then relay the session unseen.
`verify-full` closes this but needs a certificate issued for the asset's
address by an authority the gateway trusts, which most SQL Servers do not
have: they make themselves one at start-up.

PostgreSQL and MySQL are less exposed: the gateway refuses to send a
clear-text password without verified TLS, and their challenge exchanges
do not give the password away.

## Decision

- **The gateway reports the certificate before `LOGIN7`.** After the TLS
  handshake inside `PRELOGIN`, and before any sign-in, the database gateway
  takes the SHA-256 of the server's DER certificate and sends it to the
  control plane (`POST /internal/v1/gateway/connections/{id}/sqlserver-certificate`,
  SQL Server connections being authorized only).
- **Trusted on first use, then required**, as RDP certificates and SSH
  host keys are. The first fingerprint seen for an asset is kept in
  `assets.sqlserver_certificate` (migration 0078) and audited
  (`sqlserver_certificate.trusted`). Another one fails the connection
  (`sqlserver_certificate_mismatch`, `409 CERTIFICATE_MISMATCH`); the client
  is told that the certificate changed, and the password is never sent.
- **Only without `verify-full`.** With `verify-full` the authorities and
  the address decide, and nothing is kept.
- **Administrators forget it.** The asset shows the fingerprint
  (`sqlserver_certificate_fingerprint`); `PATCH /orgs/{org}/assets/{id}`
  with `forget_sqlserver_certificate` clears it, audited, behind the
  *forget* button of the asset's page.
- The SQL workbench's SQL Server sessions go through the same server
  (in-memory listener, ADR-0073): the same check applies.
- Windows accounts ([ADR-0099](0099-sqlserver-windows-accounts.md)) send
  no password in `LOGIN7` and bind NTLMv2 to the TLS link, so a relay is
  already refused; the check applies to them too, before the exchange.

## Consequences

- A renewed certificate refuses connections until an administrator
  forgets the old one. SQL Server renews the certificate it makes itself
  at each service start when none is configured: such servers should be
  given a certificate (or the gateway `verify-full`), or they will be
  refused after each restart. The message says what to do.
- The first connection trusts whatever answers, as for SSH and RDP. The
  fingerprint shown on the asset can be compared with the server's.
- One more call to the control plane per SQL Server connection.
