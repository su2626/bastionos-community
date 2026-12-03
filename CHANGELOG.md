# Changelog

Each version of BastionOS is a tag `vX.Y.Z` of this repository and the same
tag of `bastionos-premium`. A tag publishes the Community images on
`ghcr.io/su2626/bastionos/<service>:X.Y.Z` (and `X.Y`), the deployment
bundle `installer:X.Y.Z`, and the signed Enterprise archive
`bastionos-enterprise-X.Y.Z.tar.gz` in the release bucket. The CI refuses a
tag whose version has no section here or differs from the Helm chart's.
How to cut a version: [docs/deployment/RELEASING.md](docs/deployment/RELEASING.md).

## [Unreleased]

## [1.5.2] - 2026-12-03

License and image metadata only: no migration, nothing changes in how BastionOS runs.

### Licensing

- BastionOS Community is open source under the GNU Affero General Public
  License v3 (`AGPL-3.0-only`, ADR-0118), in place of the Business Source
  License 1.1 of 1.3.0 to 1.5.1: no Additional Use Grant, no Change Date.
  The Enterprise editions stay under a commercial license. The CLA moves
  to version 1.1 (it names the AGPL), and the console's License page links
  to the source.

### Fixed

- `bastionos` finds Docker Compose when it is installed for the user only
  (`~/.docker/cli-plugins`, as with rootless Docker): it stopped with
  "Docker Compose v2 is required" since it keeps its registry login in its
  own Docker configuration.

### Release

- The published images no longer carry BuildKit provenance and SBOM
  attestations; they stay signed with cosign.

## [1.5.1] - 2026-12-02

Documentation only: no migration, nothing changes in the product.

### Changed
- The engineering rules are in
  [docs/ENGINEERING-RULES.md](docs/ENGINEERING-RULES.md); the ADR status
  lines give the date of acceptance.

## [1.5.0] - 2026-12-01

The premium modules come with the Enterprise archive. One migration
(0087), applied by `bastionos upgrade`.

### Added
- **The premium modules reach Enterprise customers** (ADR-0117). The signed
  Enterprise archive now holds the six premium modules (Access Workflow,
  Secrets Autopilot, Infrastructure Discovery, Compliance Center,
  Operations & HA, Security Intelligence). `bastionos upgrade --edition
  enterprise`, `bastionos upgrade` and `bastionos apply` start the modules
  the imported license names, and only those; no registry access is
  needed. After importing a new license in the console, run `bastionos
  apply`.
- `bastionos backup` saves the premium modules' databases too, and
  `bastionos restore` puts them back.

### Changed
- `bastionos install` no longer asks about premium modules (they come
  with the Enterprise archive); its summary tells how to switch to
  Enterprise.

### Fixed
- A fresh installation opened the console on the organization `main`, of
  which its first administrator was not a member ("Mes accès" said so). The
  first administrator now administers `main` as well; migration 0087 does the
  same for installations made before, as long as nobody uses `main` yet. The
  console opens an organization the user belongs to before one they only see
  as an installation administrator.

## [1.4.1] - 2026-11-30

Security fixes from the internal penetration test of 30 November
([report](docs/security/PENTEST-2026-11-30.md)). One migration (0086),
applied by `bastionos upgrade`.

### Security

- **Data masking: aliases and unicode identifiers** (PT3-DB-01, W5-DB-01).
  A keyword used as an alias (`SELECT 1 minus, card_number x`) ended the
  select list early, and a PostgreSQL unicode identifier with an alias
  (`U&"\0063ard_number" AS x`) was not recognised: the columns came back
  unmasked, CSV export included. On SQL Server, a statement split over two
  lines is now judged as one (PT3-GWENTERPRISE-01).
- **A disable by an administrator holds** (PT3-DIRSYNC-01,
  W3-REGREACTIVATE-01/02). Directory synchronization, and SCIM in
  Enterprise, no longer enable again a user an administrator disabled
  (migration 0086).
- **Command policies** (PT3-SSH-01, PT3-SSH-02). An unclosed bracketed
  paste sent by the client no longer turns off checks and records toward
  a target without bracketed paste. A line typed before the target
  answered the previous Enter, or while a command ran in bash, is checked
  and recorded.
- **MySQL gateway** (PT3-DBWIRE-01): protocol commands beyond plain
  statements are no longer relayed unchecked: `COM_FIELD_LIST` is checked
  and recorded as `SHOW COLUMNS`, harmless ones (ping, statistics…) pass,
  the others (`COM_PROCESS_KILL`…) are refused.
- **Image signatures tied to the version** (W4-WEBINSTALL-01): the
  installer and `bastionos` accept an image only if its signature names
  the version being installed.
- **SQL workbench CSV export** (W3-WORKBENCH-01): the header row is
  neutralised like the cells.
- **API answers not cached by the browser** (W5-WEB-01): every API answer
  carries `Cache-Control: no-store`.
- Hardenings: branding SVG event handlers, `.secrets/` at 0700 on a
  manual Compose install.

### Fixed

- **An upgrade no longer stops on an unhealthy gateway.** When an upgrade
  recreated the control plane and a gateway together, the previous
  gateway could not give its instance lease back, and the new one waited
  up to a minute for it: `bastionos upgrade` could end with "the stack did
  not become healthy" while the gateway came up a few seconds later. The
  gateways now have a 90-second start period (Compose and Helm).
- `compose.relay.yaml` and `compose.relay-local.yaml` parse again.

## [1.4.0] - 2026-11-30

### Console

- **One tree for every access in the terminal space.** SSH, Telnet,
  desktops (RDP, VNC), databases, Redis, MongoDB and Kubernetes sit in the
  same tree, each with the icon of its kind. The connection window offers
  the modes the asset has, and each opened asset gets its own tab at the
  top of the terminal area: desktops and the SQL workbench open there
  like shells and fit in the panes. « Mes accès », Databases and Desktops
  open the terminal space; `/desktops/open` and `/sql` still work.

### Organizations

- **Organizations beyond the first are read-only in Community**
  (ADR-0116). An installation that holds several organizations (made under
  an Enterprise license, then run by Community images or with the license
  ended) keeps the system organization and its first organization fully
  usable; the others stay readable and reachable but refuse new
  configuration (assets, accounts, members, groups, policies:
  `EDITION_REQUIRED`, `multi-org`). Connecting with what exists, ending
  access, the secrets of existing accounts and LDAP and Active Directory
  stay possible: access is never cut. Disabling the first organization
  makes the next one usable. An Enterprise Standard license opens them all
  again.

### Directories

- A directory can be deleted from the console even after it has
  synchronized (ADR-0115). One that never ran is removed; one that ran is
  retired: it leaves the list and frees its name, its run history stays,
  its active users are disabled (never deleted), its groups stay without
  the members it brought. Added again with the same settings, it takes
  its users and groups back by their immutable identifier. The console
  says beforehand how many users deletion disables.

### Security

- SQL workbench export from MySQL or MariaDB: a quote in a table or schema
  name is now doubled instead of escaped by a backslash, so the
  information_schema queries of an export stay one literal on a server
  running with `NO_BACKSLASH_ESCAPES` (as the console's catalog already
  did). The statements still went through the command policies.
- Dependencies: MongoDB Go driver 2.10.1, go-ntlmssp 0.1.1,
  edwards25519 1.2.0 (advisories reported by the code scanner).
- Dockerfiles: the base images are pinned by digest in the `FROM` lines
  themselves (they were through build arguments), where Dependabot
  updates them.
- Reviewed scanner findings on string-built SQL and file reads: all are
  constant fragments with bound values, quoted identifiers, or paths from
  the operator's configuration; each line says why (`#nosec`).

### Fixed

- **Upgraded from 1.1 or 1.2, an installation whose assets were in the
  system organization opened on an empty organization `main`.** Migration
  0082 (1.3.0) made `main` because no other organization existed, and the
  console opens the first organization that is not the system one; the
  assets were still there, under « System » in the organization list.
  Migration 0085 disables that `main` when the system organization holds
  assets and `main` holds no asset, member or role binding: the console
  opens the system organization again. An installation that started using
  `main` keeps it.
- `compose.ha.yaml` with `compose.enterprise.yaml`: the second control
  plane, SSH gateway and database gateway now run the Enterprise images,
  as the first ones do. They ran the Community images, which wait for the
  first instance's lease, then fail (ADR-0114): Enterprise high
  availability with Docker Compose did not start its replicas.

### Release

- Each version's Community source is committed to the
  `bastionos-community` repository under the BSL 1.1, one commit per
  version, after checks that it holds no Enterprise code, no secret and
  no development license root.

### Upgrade notes

- **From 1.1.0, name the version once:** `sudo bastionos upgrade 1.4.0`.
  The `bastionos` command of 1.1.0 reinstalls its own version when none is
  given (`BastionOS 1.1.0 → 1.1.0`); finding the latest version came with
  1.1.1. From 1.1.1 on, `sudo bastionos upgrade` alone is enough.
- **Several organizations in Community:** only the first can still be
  configured, the others keep their access but become read-only (see
  Organizations). An installation that
  needs them all keeps an Enterprise Standard license or moves to it
  before upgrading.
- Migration 0084 changes no existing row; migration 0085 may disable an
  empty `main` (see Fixed). Both run on `bastionos upgrade`.

## [1.3.0] - 2026-11-29

### Licensing

- The core's source is available under the Business Source License 1.1
  (ADR-0112): free production use, no competing product or service, no
  circumventing of the license checks; each
  version becomes Apache-2.0 four years after its release. SECURITY.md,
  CONTRIBUTING.md (with a CLA), TRADEMARKS.md and SPDX headers.
- The implementations of the Enterprise functions are no longer in the
  core (ADR-0111): single sign-on, SCIM, the RADIUS client, the audit
  export, custom roles, supervisors, remote gateways, SQL Server and
  Oracle Database are the Enterprise images'. A Community build refuses
  them (`EDITION_REQUIRED`) whatever the license, and keeps what exists
  readable.
- A fresh installation has its organization from the start (`main`,
  migration 0082; rename it in the console). Creating more organizations
  is the Enterprise build's (Standard, ADR-0113): a Community build refuses
  it whatever the license.
- Community runs one instance of each service (ADR-0114): the control
  plane and each gateway hold a lease while they serve, and a second
  instance waits for it two minutes, then fails. Several replicas are the
  Enterprise images'. The Helm chart has one replica of each service by
  default. **Upgrade note:** a Community installation with
  `compose.ha.yaml` or Helm replicas above 1 keeps one instance of each;
  remove the others. Migrations 0082 and 0083 only add. The link that
  carries live views between replicas of the SSH gateway is the
  Enterprise images' too: the core keeps the two ends of a view
  (`proxy.ViewRelay`, `ServePeerView`).

### Upgrade notes

- **A Community installation running in high availability goes back to
  one instance of each service.** With `compose.ha.yaml` or Helm replicas
  above 1, the second instance of the control plane and of each gateway
  waits two minutes for the lease, then stops: only one serves. Nothing is
  lost (data, audit and recordings are in the database and the object
  store), but there is no more failover. Remove the extra instances, or,
  to keep them, move to Enterprise in place before upgrading: import an
  Enterprise license (console **License** page, or
  `controlplane license import`), then `bastionos upgrade --edition
  enterprise`. Several replicas are Enterprise Standard (active/passive)
  and Ultimate (active/active).
- A Community build no longer serves single sign-on, SCIM, RADIUS, the
  audit export, custom roles, supervisors, remote gateways, SQL Server or
  Oracle Database, even with a license: what exists stays readable.
  An installation that uses them moves to the Enterprise images the same
  way, `bastionos upgrade --edition enterprise`.
- Migrations 0082 and 0083 only add; they run on `bastionos upgrade`.

### Console and administration

- **A newer release is told in the console** (ADR-0107). Those who manage
  the license see `↑ X.Y.Z disponible` in the top bar and beside the
  control plane's version, and the License page gives the command
  `bastionos upgrade X.Y.Z`. The control plane reads the latest version
  twice a day from the public installer, with nothing about the
  installation in the request; `BASTION_UPDATE_CHECK=false` turns the
  call off, and the air-gapped installer sets it.
- `controlplane license import [FILE]` imports a license from a shell on
  the control plane, with the console's verification and audit, for an
  installation without a console session (air-gapped, test clusters).

### Dependencies

- **Dependencies brought up to date.** Bundled services: Valkey 9.2 (it
  keeps nothing on disk, so nothing to migrate), NATS 2.15.3 and OpenBao
  2.7.3. Console: react-router 8 and TanStack Query 5.108. Go:
  `golang.org/x/crypto` 0.59, `pkg/sftp` 1.13.12 and the AWS SDK.

## [1.2.0] - 2026-11-29

### Security

- **Data masking in the SQL workbench** (Community, ADR-0108). Masking
  policies name columns by pattern (`card_number`, `*iban*`, `phone*`) and
  show their values redacted, partly hidden (`************1111`), as
  `j***@example.com` or as a stable digest, to the users and on the
  accounts they name. Results and exports are masked by the gateway;
  renamed or computed columns are masked too; statements that could copy
  the values elsewhere and dynamic SQL are refused; a masked account is
  reachable from the workbench only, not from database clients. Console:
  **Access control → Data masking**. Migration 0080.

### Community (free: unlimited assets, one organization, one node)

- **Native RDP clients.** A desktop (RDP or VNC) opens in mstsc, Remmina or
  FreeRDP through the bastion: « Mes accès » downloads a `.rdp` file whose
  user name is a single-use ticket of five minutes. The account's secret
  stays in the bastion; recording, audit and policies are those of the
  browser desktop. The gateway listens on port 3389 (`BASTION_RDP_PORT`);
  `bastionos install` asks for it. ADR-0109.

### Enterprise Basic (up to 50 assets)

- **Native Oracle clients.** SQL Developer, DBeaver, JDBC thin,
  python-oracledb and go-ora reach Oracle assets through the database
  gateway, not only the SQL workbench. The console issues a connection
  token with its own service name (`bastion_…`); the client connects with
  TCPS to port 12484 (`BASTION_ORACLE_PORT`) with the token as its
  password. The account's password stays in the bastion; audit, recording
  of statements and policies are those of the other databases. Thin
  clients only (OCI and sqlplus are refused). Migration 0081. ADR-0110.

### Upgrade notes

- Two new ports are published: 3389 (native RDP) and 12484 (native Oracle,
  Enterprise Basic). Open them in the firewall if they are to be used;
  `BASTION_RDP_PORT` and `BASTION_ORACLE_PORT` in `deploy/compose/.env`
  move them, Helm `sshGateway.service.rdpPort: 0` turns RDP off.
- Migrations 0080 and 0081 only add tables and columns; they run on
  `bastionos upgrade`.

## [1.1.1] - 2026-11-27

### Installation

- **`bastionos upgrade` without a version takes the latest one.** It used
  to take the installed version again (`1.0.0 → 1.0.0`). It now reads the
  latest stable version (`BASTION_LATEST` of the public installer) and
  upgrades to it, or says "already up to date". Running the curl command
  again on an installed host does the same. A host that follows `main` or a
  build pulls it again as before; an air-gapped one names its version.
  `BASTION_LATEST_URL` replaces the address it is read from.

## [1.1.0] - 2026-11-27

### Security

- **Signed images.** Every image is signed with cosign without a key
  (GitHub Actions OIDC). The installer and `bastionos install` and
  `upgrade` check the signature of the installer image and of every
  BastionOS image before running it, and run it by digest (PT2-07). Images
  of 1.0.0 were published unsigned: they pass with a warning.
  `BASTION_SKIP_IMAGE_SIGNATURE=1` skips the check for a mirror that drops
  signatures.
- **Redis TLS by default.** The database gateway connects to Redis and
  Valkey servers with TLS by default (`BASTION_DB_REDIS_SERVER_TLS=require`,
  Helm `dbGateway.redisServerTLS`), so that the account's password never
  crosses a link in clear unless chosen (PT2-04). **Upgrade note:** a
  server without TLS is now refused; set the variable to `off` in
  `deploy/compose/.env` (then `bastionos apply`) to keep it, or enable TLS
  on the server and prefer `verify-full`.

### Licensing

- **Production root key.** The root of the key ceremony of 2026-11-27
  (`root-2026`) is compiled in: trust registries signed by it verify, so
  licenses issued by the Control Center (control.bastion-os.com) unlock the
  Enterprise editions. 1.0.0 knows no root and stays Community.
- **A ceiling during the grace.** Over the edition's asset cap, the 7 days
  of grace now accept additions up to the cap and a fifth more (Basic 60,
  Standard 600), then refuse them at once; nothing that exists is cut
  (ADR-0106, PT2-I2). `GET /system/license` returns `assets.ceiling`.

### Installation

- **`bastionos` by name after `curl | bash`.** The installer only linked
  the command from `/usr/local/bin`, when it could write there, and said
  nothing otherwise: `bastionos upgrade` was "command not found" for a
  docker-group user, under rootless Docker, or in a root shell without
  `/usr/local/bin` in its PATH. As root, the installer, `bastionos install`
  and `bastionos apply` (so every upgrade) now link it from both
  `/usr/local/bin` and `/usr/bin`; otherwise from `~/.local/bin`; and they
  give the full path (`<dir>/bastionos`) when it is not in PATH. Running
  the curl command again on an installed host makes the links before
  upgrading. **On a host installed with 1.0.0:** run the curl command again,
  or `ln -sf /var/dck/bastionos/bastionos /usr/bin/bastionos` as root.

## [1.0.0] - 2026-11-25

The first numbered version. Installations that followed `main` move to it
with `bastionos upgrade 1.0.0`, Enterprise ones included (their archive is
fetched through the Control Center once the license is checked).

### Community (free: unlimited assets, one organization, one node)

- **Protocols.** SSH, SFTP and SCP with per-file audit and upload and
  download rights; Telnet; RDP and VNC in the browser; the web terminal with
  side-by-side panes; zones and jump hosts; site connectors.
- **Databases.** Native proxies for PostgreSQL, MySQL, MariaDB, MongoDB and
  Redis/Valkey with connection tokens; the SQL workbench in the console;
  every statement, prepared statements with their parameters, recorded before
  it reaches the server; client certificates issued by OpenBao.
- **Kubernetes.** kubectl, k9s and Lens through the database gateway, every
  request decided and recorded.
- **Audit.** Session recording (encrypted per organization), command records,
  replay with watermark, the per-organization hash chain, audit retention.
- **Control.** Access policies with schedules, networks and actions, the
  four-step rule editor; command policies (block, alert, review before
  running); ad hoc commands on up to 500 accounts; session sharing; panic mode
  (targeted or full freeze, OpenBao sealed on request).
- **Identity.** Local accounts, MFA for everyone (TOTP, passkeys, recovery
  codes), LDAP and Active Directory with fallback servers tried in turn when
  one cannot be reached, built-in roles.
- **Secrets.** OpenBao shipped or the customer's own; account secrets
  write-only; password and SSH key rotation from the console; account push.
- **Operations.** One-line installer with HTTPS (Let's Encrypt, own
  certificate, reverse proxy or self-signed), `bastionos upgrade`, encrypted
  backup and restore, air-gapped bundle, Helm chart, metrics and traces.
- **Console.** Two layouts (Console and Classic, light or dark), "My
  accesses" with every account a user may open.

### Enterprise Basic (up to 50 assets)

- Single sign-on per organization: OIDC and SAML 2.0.
- Custom roles.
- SQL Server (native proxy, SQL accounts and Windows accounts signed in by
  the gateway with NTLMv2) and Oracle (SQL workbench) targets.
- Remote gateways and the access relay for external users.
- Audit export to Loki, Elasticsearch, OpenSearch, Syslog and NATS JetStream.

### Enterprise Standard (up to 500 assets)

- Several organizations; live supervision of sessions.
- Access Workflow, Secrets Autopilot, Infrastructure Discovery.
- Recordings and audit kept beyond 90 days.
- Active/passive high availability.

### Enterprise Ultimate (unlimited assets)

- Active/active high availability.
- Compliance Center, Security Intelligence, Operations & HA.

### Licensing

- Four editions in one signed license; the asset cap counts every asset of
  the installation, with 7 days of grace before new assets are refused
  (nothing existing is cut).
- After a license ends: single sign-on stops but local administrators still
  sign in, high availability runs on the primary node only, other Enterprise
  functions turn read-only; sessions, audit, recordings and data are never
  touched. Administrators see a banner 30 days before.
- The system organization counts toward the organization limit, and licenses
  of the former editions are capped (findings of the November penetration
  test).
- Community to Enterprise in place, and back, without reinstalling:
  `bastionos upgrade --edition enterprise|community`.

### Not in 1.0.0

SCIM, RADIUS, SMS alerts and the console in the customer's colours
(Enterprise) are under way and planned for a 1.x version.
