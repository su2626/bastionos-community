# BastionOS

BastionOS is a self-hosted bastion and privileged access management (PAM)
platform. Your users reach servers, databases, Kubernetes clusters and
desktops through BastionOS's gateways. Their native tools keep working
(OpenSSH, `psql`, `mysql`, `kubectl`, `mstsc`), and every session is
authorized, recorded and audited.

This repository is **BastionOS Community**. It is free and open source,
under the [GNU Affero General Public License v3](LICENSE), and it can be
used in production: see [License](#license).

## What Community includes

| Area | What works |
|---|---|
| Sign-in | local accounts, TOTP and passkeys (MFA for everyone), LDAP and Active Directory with user and group sync and high availability, predefined roles |
| Inventory | unlimited assets in searchable trees, accounts whose secrets are write-only in OpenBao, manual and scheduled rotation, zones and jump hosts |
| Access | access rules (deny wins), command rules (alert, block, review), approval requests, ad hoc commands, panic mode |
| SSH | gateway for OpenSSH clients and the web terminal, SFTP/SCP, Telnet devices, recordings, command records, session sharing |
| Databases | native proxy for PostgreSQL, MySQL/MariaDB, ClickHouse, MongoDB, Redis/Valkey and Kubernetes; a SQL workbench in the browser with column masking and exports |
| Desktops | RDP and VNC in the browser and from native RDP clients |
| Audit | a signed audit chain kept locally, with search and retention |
| Deployment | Docker Compose, Helm, an air-gapped bundle, backup and restore |

Community covers one organization on one node. The **Enterprise** editions
(Basic, Standard, Ultimate) add the following:

- single sign-on (OIDC and SAML), SCIM and RADIUS;
- custom roles, supervision and more than one organization;
- SQL Server and Oracle Database;
- remote gateways and access relays;
- audit export to a SIEM, high availability, and the premium modules.

They are not in this repository: they are distributed as signed images to
customers, with a license (<https://bastion-os.com>). A Community
installation moves to Enterprise in place, without reinstalling
(`bastionos upgrade --edition enterprise`).

## Install

On a Linux host with Docker and Compose v2:

```sh
curl -fsSL https://raw.githubusercontent.com/su2626/bastionos-install/main/install.sh | sudo bash
```

The installer verifies the signature of the release, asks for the public
address and the HTTPS certificate, starts the stack and checks its health.
To begin, read the [getting started](docs/guides/GETTING-STARTED.md) guide for
administrators and the [connecting](docs/guides/CONNECTING.md) guide for users.
Every document is listed in [`docs/INDEX.md`](docs/INDEX.md).

## Development

Requirements: Go 1.27, Node.js 22, Docker with Compose v2.

```sh
make test                 # Go and web unit tests
make up                   # build images, generate local secrets, start the stack
curl http://127.0.0.1:8080/api/v1/system/health
open http://127.0.0.1:8081
make down
```

`./scripts/dev-secrets.sh` writes random passwords to `deploy/compose/.secrets/`
(git-ignored). The development stack is for tests only: its OpenBao unseals
itself with a key kept next to its data (ADR-0051), which is never acceptable
in production. Every published port can be changed, for example
`BASTION_SSH_PORT=2223 make up`; the ports are listed in the header of
`deploy/compose/compose.yaml`.

The architecture decisions are in [`docs/adr`](docs/adr), and the status of
each capability is in [`docs/STATUS.md`](docs/STATUS.md). To contribute,
read [CONTRIBUTING.md](CONTRIBUTING.md). Contributors sign a
[CLA](CLA.md).

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md),
and never in a public issue.

## License

BastionOS Community is licensed under the
[GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`,
ADR-0118). You may run, study, change and redistribute it, including in
production. If you distribute a modified version, or let users reach a
modified version over a network, you must offer them its source under the
same license.

The Enterprise editions (BastionOS Enterprise Basic, Standard and Ultimate)
are built on this core with functions that are not in this repository; they
are available under a commercial license from Lefeuvre IT Systems. Versions
1.3.0 to 1.5.1 were published under the Business Source License 1.1.

The name BastionOS and its logo are not licensed: see
[TRADEMARKS.md](TRADEMARKS.md). Third-party components keep their own
licenses.
