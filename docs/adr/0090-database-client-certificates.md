# ADR-0090: Client certificates to databases, issued by OpenBao

- Status: Accepted, amended by [ADR-0091](0091-one-authority-per-database.md)
  (one authority per database). Asked by the product owner, 2026-11-22: PostgreSQL,
  MySQL, MariaDB, MongoDB and Redis; not SQL Server or Oracle for now)
- Date: 2026-11-22

## Context
The database gateway signs in to servers with an account's password
(ADR-0032, ADR-0033, ADR-0060, ADR-0064). It verifies the server's
certificate in `verify-full`, but it presents none. Customers who
authenticate their database clients with certificates, which is mutual
TLS, could not put BastionOS in front of those servers. A password stored
in the vault is also a secret that lasts: whoever reads it can sign in
until it is rotated.

OpenBao is shipped with BastionOS (ADR-0007), and its PKI engine issues
certificates. The control plane already hands each gateway the secret of
one connection as a single-use, response-wrapped token (ADR-0005).

## Decision
- **Credential type `certificate`.** An account of an asset with the
  protocol `postgresql`, `mysql` (MySQL and MariaDB), `mongodb` or `redis`
  can have the credential type `certificate`. For each connection, the
  gateway presents a new client certificate whose common name is the
  account's user name.
  - Its subject is `O=BastionOS, CN=<user>, serialNumber=<organization
    ID>` (amended 2026-11-22, see below).
  - Its secret is optional. With a password, the gateway also signs in
    with it, which Redis always needs. Without one, the certificate alone
    signs in, and the server checks the organization as well as the user:
    - PostgreSQL 14 or later: `cert clientname=DN map=bastionos` in
      `pg_hba.conf`, with a map in `pg_ident.conf` that takes only the
      subjects of that organization;
    - MySQL and MariaDB: a user with no password and `REQUIRE SUBJECT
      '/O=BastionOS/CN=<user>/serialNumber=<org>'`;
    - MongoDB: `MONGODB-X509` on `$external`, user
      `serialNumber=<org>,CN=<user>,O=BastionOS`.
  - SQL Server, Oracle, Kubernetes and the SSH-side protocols refuse the
    type: the control plane answers `certificate_unsupported`.
  - Reusable accounts (ADR-0028) cannot have it: a certificate is issued
    for one account, not shared.
- **Issued per connection, wrapped, never stored.** When it decides a
  connection on such an account, the control plane asks OpenBao to issue
  the certificate:
  - mount `BASTION_DB_PKI_MOUNT` (default `bastionos-pki`), role
    `BASTION_DB_PKI_ROLE` (default `db-client`);
  - a lifetime of 5 minutes;
  - with response wrapping, as for secrets, so the control plane never
    sees the private key.

  The gateway checks that the token wraps that role's issue, unwraps it
  once, and checks the certificate: its common name is the account's
  user name, it allows client authentication, and it expires within 15
  minutes. The key stays in the gateway's memory for the handshake only.
  OpenBao does not store the certificates (`no_store`). The connection is
  audited as any other, with its account's credential type.
- **Verified servers only.** The gateway uses a certificate account only
  in `verify-full` for that protocol: `BASTION_DB_SERVER_TLS`,
  `BASTION_DB_REDIS_SERVER_TLS` or `BASTION_DB_MONGODB_SERVER_TLS`. The
  connection is refused otherwise, with the reason. A server that is not
  verified could read the queries of a session it was not meant to
  answer.
- **The gateway says it can.** It asks for decisions with
  `client_certificates: true`. The control plane refuses a certificate
  account to a gateway that does not, with the reason `gateway_outdated`,
  so a mixed version never connects without the certificate.
- **The authority.** The PKI mount's issuer is the CA that database
  servers trust. Any signed-in user can read it at
  `GET /system/database-client-ca`, since it is not a secret. The account
  form offers it for download.
  - The bundled OpenBao's bootstrap creates the mount, a root CA
    ("BastionOS database clients", 10 years) and the role.
  - A customer's OpenBao team can instead put an intermediate signed by
    their own PKI there. The gateway then presents the intermediates of
    the issue's `ca_chain` after the certificate, and the servers trust
    that PKI's root: OpenSSL does not stop at an intermediate it trusts.
  - The CA must be dedicated to BastionOS: whatever it signs, a server
    that trusts it accepts.
- **OpenBao policy.** The control plane gets `update` on
  `<mount>/issue/<role>` and `read` on `<mount>/cert/ca`. The gateways get
  nothing new, since they only unwrap. These paths are optional: when
  they are missing, the preflight check warns instead of failing, so an
  existing OpenBao keeps working. Without OpenBao or its PKI mount,
  certificate accounts are refused with `credential_unavailable`.

The role allows any common name: database user names are not host names.
It sets `client_flag` and no `server_flag`, an ECDSA P-256 key, `ttl` 5
minutes and `max_ttl` 15 minutes, `no_store`, no IP or URI names, a fixed
organization "BastionOS", and `allowed_serial_numbers` for the subject's
serialNumber.

### Amendment, 2026-11-22: the organization in the subject (PT-07)
The global penetration test found that the administrator of one
organization could create an asset on another organization's database
server, with a certificate account of a user that server trusts, and sign
in: the authority is the installation's, and the subject named only the
user. The control plane now asks for the serialNumber of the account's
organization, the gateway checks it against its grant, and the servers
must require it (above). One authority per organization, which would
remove the need for the server's check, is still not done: the PKI role
sets a fixed organization, and the serialNumber is the attribute OpenBao
lets each issue choose. A server set up with plain `cert`, which checks
the common name only, stays exposed; the documentation and the account
form say so.

## Consequences
- A database can trust BastionOS by certificate, and no password needs
  to be stored for it.
- One migration (0071) allows the new credential type on accounts.
- Tested against real servers in CI (`scripts/db-cert-targets.sh`):
  PostgreSQL 17 with `cert clientname=DN` and a map, MySQL 8.4 with
  `REQUIRE SUBJECT` naming the organization and no
  password, and Valkey 8.1 with `tls-auth-clients yes` and a password.
  MongoDB's `MONGODB-X509` is not tried against a real server: CI runs
  FerretDB, which has no X.509 sign-in.
- Not done: one authority per organization. They share the installation's
  CA, and only the control plane can have it sign. Also not done: SQL
  Server and Oracle (product owner's choice), and certificates for
  database connection tokens' own clients.
