# ADR-0091: One client certificate authority per database

- Status: Accepted (asked by the product owner, 2026-11-22: "Une par
  base", with a button that sets up mTLS and says what to install on the
  server)
- Date: 2026-11-22

## Context
ADR-0090 issues the client certificates of database connections from one
authority, the PKI mount's root, shared by every database and every
organization of the installation. A server that trusts it accepts any
certificate BastionOS issues, for any database. The subject names the user
and, since PT-07, the organization, and the server must check both. That
leaves a server set up with a common-name check alone exposed to an
account of another asset or another organization with the same user name,
and administrators have to download one authority and paste the right
settings on each server by hand.

## Decision
- **An authority per database asset.** Each asset that accepts
  PostgreSQL, MySQL (and MariaDB), MongoDB or Redis can have its own
  issuer in the PKI mount, named `asset-<asset ID>`, with a key of the
  same name generated inside OpenBao (EC P-256, ten years, subject
  `O=BastionOS, CN=BastionOS database <asset name>`). The key never
  leaves OpenBao. The name is derived from the asset, so nothing in the
  database can point an asset at another's authority.
- **Issued by it, checked twice.** The control plane issues each
  connection's certificate through `<mount>/issuer/asset-<id>/issue/<role>`
  and puts the issuer in the wrapped certificate. The gateway's unwrap
  checks that the token was created on exactly that path, and the
  gateway checks that the issuer is its grant's asset's. The organization
  check of PT-07 stays.
- **Set up by an administrator, never on the fly.** `POST
  /orgs/{orgId}/assets/{assetId}/client-ca` (`assets:write`) creates the
  authority if the asset has none and returns it. It is audited as the
  asset's `create_client_ca`. `GET` (`assets:read`) returns it, or `404`.
  `DELETE` (`assets:write`) removes it and its key, audited as
  `delete_client_ca`. Rotating means removing and setting up again, then
  updating the server. An asset without an authority refuses its
  certificate accounts with `certificate_authority_missing`. Connecting
  never creates one: an authority exists only when an administrator chose
  it, and the server is configured to trust it. The authority also goes
  when the asset is deleted.
- **No change left unrecorded.** The asset keeps the fingerprint of its
  authority as last audited (`client_ca_sha256`, migration 0072). Setting
  up and removing compare it with OpenBao, with the asset locked, and
  record any difference in the same transaction as the new fingerprint:
  an OpenBao change whose record was lost (the commit failing after
  OpenBao answered) is recorded by the next call, marked `recovered`.
  Once OpenBao has answered, the request's cancellation no longer stops
  the record. A removal always asks OpenBao to remove the key too, even
  when the authority is already gone.
- **The console's button.** The asset's page has an mTLS panel: "set up
  mTLS", the fingerprint and expiry, the PEM to download, and the
  settings for each of the asset's protocols. These settings name the
  asset's certificate accounts and the organization:
  - PostgreSQL: `ssl_ca_file`, a `cert clientname=DN map=bastionos` line
    per user, and the `pg_ident.conf` map;
  - MySQL 8: `SET PERSIST ssl_ca`, `ALTER INSTANCE RELOAD TLS`, and
    `CREATE USER … REQUIRE SUBJECT` (`FLUSH SSL` for MariaDB);
  - MongoDB: `net.tls.CAFile` and the `$external` user;
  - Redis and Valkey: `tls-ca-cert-file` and `tls-auth-clients yes`.

  BastionOS has no access to the server's files: the administrator applies
  them.
- **No installation-wide root.** The bundled bootstrap no longer generates
  one. The control plane's policy no longer reads `<mount>/cert/ca` nor
  issues from `<mount>/issue/<role>`. It gets:
  - `update` on `<mount>/issuer/+/issue/<role>` and
    `<mount>/issuers/generate/root/internal`;
  - `read` and `delete` on `<mount>/issuer/+`;
  - `read` on `<mount>/issuer/+/json`;
  - `delete` on `<mount>/key/+`.

  The gateways' policies do not change. `GET /system/database-client-ca`
  is removed.

## Consequences
- A server trusts only its own database's certificates. An account on
  another asset, of this organization or another, is refused by the
  server's TLS handshake, whatever its user name.
- Upgrading from ADR-0090 as first shipped:
  - certificate accounts are refused (`certificate_authority_missing`)
    until an administrator sets up their asset's authority and the
    server trusts it instead of the old one;
  - the old root of the mount stays in OpenBao, unused, and can be
    removed;
  - a customer's OpenBao needs the new policy (`controlplane openbao
    policy`).
- A customer who wants these authorities under their own PKI cannot have
  that yet: each is a root. An intermediate per database, signed by the
  customer's root, would need their PKI to sign a CSR per asset.
- The integration test (`scripts/openbao-integration.sh`) creates two
  authorities with the shipped policy, under a namespace. It checks that a
  certificate verifies against its own authority only, and that a removed
  authority issues nothing more.
