# BastionOS

**A self-hosted bastion for SSH, databases, Kubernetes and remote desktops.
Every session is authorized, recorded and audited, and your users keep
their own tools.**

[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-e9a23b)](LICENSE)
[![Latest release](https://img.shields.io/github/v/release/su2626/bastionos-community?color=e9a23b)](https://github.com/su2626/bastionos-community/releases)
[![Live demo](https://img.shields.io/badge/demo-in%20your%20browser-e9a23b)](https://bastion-os.com/demo/?lang=en)
[![Listed on Open Source Alternative](https://opensourcealternative.dev/badges/listed.svg)](https://opensourcealternative.dev/)

[Live demo](https://bastion-os.com/demo/?lang=en) (runs in your browser, no sign-up)
· [Website](https://bastion-os.com)
· [Documentation](https://docs.bastion-os.com)
· [Install](#install)
· Listed on [Open Source Alternative](https://opensourcealternative.dev/)

BastionOS sits between your people and your infrastructure. Users connect
with OpenSSH, `psql`, `mysql`, `kubectl` or an RDP client, or from the web
console, which also opens the web admin pages of Proxmox, iDRAC, vCenter
or a firewall in an isolated browser. BastionOS checks who may reach what, injects the credentials from
a vault so nobody sees them, blocks or flags dangerous commands, records
the session and writes everything to a signed audit trail. It is an
open source alternative to products such as JumpServer, Teleport or
commercial PAM suites, and it installs with one command on a Linux host
with Docker.

![An SSH session through the bastion: sudo reboot is refused by policy and shows up in the command log](docs/images/demo.gif)

| | |
|---|---|
| ![The web terminal: a command blocked by policy, the session recorded](docs/images/terminal.png) | ![The SQL workbench: queries go through the database gateway and are logged](docs/images/sql-workbench.png) |
| Web terminal, recorded, with command rules | SQL workbench for PostgreSQL, MySQL, ClickHouse |
| ![Every command run through the bastion, accepted or refused](docs/images/commands.png) | ![The audit trail: hash-chained, with integrity check](docs/images/audit.png) |
| Command log across all sessions | Hash-chained audit trail |

The screenshots come from the [live demo](https://bastion-os.com/demo/?lang=en),
with fictitious data.

This repository is **BastionOS Community**: free and open source, under the
[GNU Affero General Public License v3](LICENSE), and usable in production.
If BastionOS is useful to you, a star on
[GitHub](https://github.com/su2626/bastionos-community) helps others find it.

## What Community includes

| Area | What works |
|---|---|
| Sign-in | local accounts, TOTP and passkeys (MFA for everyone), sign-in rules (networks, hours, client, confirmation by a reviewer), API tokens with ready-made scopes, LDAP and Active Directory with user and group sync and high availability, predefined roles |
| Inventory | unlimited assets in searchable trees, import of the VMs of Proxmox VE, vCenter or ESXi, import and export as CSV, accounts whose secrets are write-only in OpenBao, manual and scheduled rotation, encrypted export of the accounts, zones and jump hosts |
| Access | access rules (deny wins) with an end date announced a week ahead, command rules (alert, block, review), approval requests, confirmation at each connection, ad hoc commands, panic mode |
| SSH | gateway for OpenSSH clients and the web terminal, SFTP/SCP, Telnet devices, short-lived SSH certificates signed by OpenBao (no secret stored), recordings, command records, session sharing with users or with a guest by link |
| Databases | native proxy for PostgreSQL, MySQL/MariaDB, ClickHouse, MongoDB, Redis/Valkey and Kubernetes; a SQL workbench in the browser with column masking and exports |
| Desktops | RDP and VNC in the browser and from native RDP clients, with clipboard, a shared drive and a certificate check per asset; a desktop client that opens PuTTY, mstsc, WinSCP or DBeaver through BastionOS |
| Web interfaces | admin pages (Proxmox, iDRAC/iLO, vCenter, firewalls, NAS) opened in an isolated browser, credentials filled in for the user, recorded like a desktop |
| Audit | a signed audit chain kept locally, with search and retention; full-text search in recorded sessions, replay from the moment found |
| Operations | a page of the background tasks (sync, checkpoints, retention, indexing) with their last run, failures and errors |
| Deployment | Docker Compose, Helm, an air-gapped bundle, backup and restore |

Community covers one organization on one node. The **Enterprise** editions
(Basic, Standard, Ultimate) add the following:

- single sign-on (OIDC and SAML), SCIM and RADIUS;
- custom roles, supervision and more than one organization;
- SQL Server and Oracle Database;
- remote gateways and external access portals;
- audit export to a SIEM, high availability, and the premium modules.

They are not in this repository: they are distributed as signed images to
customers, with a license (<https://bastion-os.com>). A Community
installation moves to Enterprise in place, without reinstalling
(`bastionos upgrade --edition enterprise`).

## How it compares

| | BastionOS Community | JumpServer Community | Teleport Community |
|---|---|---|---|
| License | AGPL v3 | GPL v3 | free only below 100 employees and $10M revenue |
| Free in production | yes, unlimited assets | yes | within the limits above |
| On the target servers | nothing: the gateway signs in with an existing account, or with a 5-minute certificate once sshd trusts the bastion's authority | nothing | a Teleport agent, or OpenSSH trusting its certificate authority |
| Shared accounts (root, sa, oracle) | secret kept in OpenBao, never shown to users | kept in JumpServer's database | no vault: each user gets a certificate |
| Sign-in in the free edition | local accounts, LDAP and Active Directory, TOTP and passkeys | local accounts, LDAP | local accounts, GitHub |
| Session recording | yes | yes | yes |

Details: [BastionOS and JumpServer](https://bastion-os.com/jumpserver-alternative),
[BastionOS and Teleport](https://bastion-os.com/teleport-alternative). The
other products are described from their public documentation; corrections
are welcome in an issue.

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
