# ADR-0099: Windows accounts of SQL Server, signed in by the gateway with NTLMv2

- Status: Accepted (2026-11-25)
- Date: 2026-11-25
- Builds on: [ADR-0065](0065-sqlserver-gateway.md) (SQL Server through the
  database gateway)

## Context

The gateway signs in to SQL Server with a SQL Server login in `LOGIN7`
(ADR-0065). Many SQL Servers of Windows shops accept only Windows accounts
(`DOMAIN\user`): mixed-mode authentication is off, or the accounts that
matter are service accounts of the domain. JumpServer Enterprise reaches
them; BastionOS did not (STATUS: "no Windows or Entra sign-in"). The
comparison of 2026-11-25 put this first among the SQL Server gaps.

A client's own Windows sign-in through the gateway is a different matter:
the gateway would have to verify the user's NTLM or Kerberos against the
domain. That stays refused: the client signs in with a connection token, as
for every protocol.

## Decision

- **An account named `DOMAIN\user`** on a SQL Server asset is a Windows
  account. Its password is in OpenBao as for any account. No new account
  type, no migration: the backslash decides (a SQL Server login cannot hold
  one).
- **The gateway signs in with NTLM, after the TLS handshake with the
  server.** `LOGIN7` carries no login and no password, the integrated
  security flag and the NTLM `NEGOTIATE` as its SSPI token; the server
  answers an SSPI token holding its `CHALLENGE`; the gateway answers it in a
  `SSPI` packet (`AUTHENTICATE`, computed from the password), then gets the
  server's `LOGINACK` or its refusal, given to the client as for a refused
  login. NTLM comes from go-mssqldb's `integratedauth/ntlm` package (BSD-3),
  already a dependency of the gateway.
- **NTLMv2 only.** A `CHALLENGE` without extended session security and
  target information would get an NTLMv1 or NTLM session response, whose
  hashes are cracked offline: the gateway refuses it before answering.
- **Bound to the TLS link (channel binding).** The `AUTHENTICATE` carries
  the channel binding of the TLS link to the server (`tls-unique`, the link
  being TLS 1.2 as SQL Server's PRELOGIN TLS is), so servers with Extended
  Protection set to *Required* accept it, and an answer relayed elsewhere
  is useless. Verifying the server's certificate (`BASTION_DB_SERVER_TLS=
  verify-full`) stays the way to know the server is the right one.
- Everything after the sign-in is unchanged: records, command policies,
  heartbeats, termination, the SQL workbench (which signs in through the
  gateway's own TDS server).

## Consequences

- Windows accounts of SQL Server work from SSMS, sqlcmd, DBeaver, drivers and
  the console's SQL workbench, with the domain password never leaving the
  gateway.
- Kerberos is not used: the gateway is not joined to the domain. A domain
  that disables NTLM (the "Restrict NTLM" policies) refuses these sign-ins;
  Kerberos (with a keytab per account) is the follow-up if a customer needs
  it.
- Microsoft Entra accounts (federated authentication) are still refused.
- Edition: SQL Server is Enterprise Basic (ADR-0098); Windows accounts are
  part of it, no separate gate.
- Tests: a fake SQL Server in `internal/mssql/windows_test.go` checks the
  NTLMv2 proof against the account's password and the channel binding to its
  own TLS link, refuses a wrong password and an NTLMv1-only server. CI's SQL
  Server 2022 on Linux has no domain, so a real Windows sign-in is not tested
  in CI; it is to be tried against a domain-joined SQL Server before a
  customer relies on it.
