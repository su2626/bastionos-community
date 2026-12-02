# ADR-0098: A Community core, and an Enterprise build from the premium repository

- Status: Accepted (2026-11-24)
- Date: 2026-11-24
- Supersedes: in [ADR-0012](0012-premium-boundary.md), the Community scope
  (SSO, unlimited assets in every edition) and the rejection of a compiled
  Enterprise build; in [ADR-0013](0013-licensing.md) and
  [USER-SEAT-PACKS-AND-ASSETS](../features/USER-SEAT-PACKS-AND-ASSETS.md),
  the editions Pro/Business/Enterprise and "no asset cap".
- Builds on: [ADR-0075](0075-premium-modules-and-module-grants.md) (premium
  modules), [ADR-0081](0081-development-license-root.md) (development
  license), [ADR-0094](0094-published-images-ghcr.md) (published images)

## Context

The product owner wants to open the core repository (`bastionos`) under a
free license later (AGPLv3 recommended, not chosen yet). On 2026-11-24 the
product owner set four editions:

| Edition | Assets in the bastion | Adds |
|---|---|---|
| Community (free) | unlimited | SSH/SFTP/SCP/Telnet, RDP/VNC, PostgreSQL/MySQL/MariaDB/MongoDB/Redis and the SQL workbench, Kubernetes, recording, local audit, LDAP/AD, MFA for everyone, predefined roles, panic mode, ad hoc commands, command review, backup; **1 organization, 1 node** |
| Enterprise Basic | 50 | SSO (OIDC, SAML) and SCIM provisioning ([ADR-0103](0103-scim-provisioning.md)), RADIUS second factor ([ADR-0102](0102-radius-second-factor.md)), custom roles, Oracle and SQL Server, remote gateways and the relay portal, audit export to a SIEM, interface customization (planned), e-mail/ticket support |
| Enterprise Standard | 500 | several organizations, live supervision and supervisors, Access Workflow, Secrets Autopilot, Infrastructure Discovery, long recording retention, SMS (planned), active/passive HA, SLA |
| Enterprise Ultimate | unlimited | active/active HA and clustered gateways, Compliance Center, Security Intelligence, Operations & HA, shortest SLA |

Each edition contains the previous one. The asset cap is the **total**
number of assets in the bastion, all organizations together. Over the cap:
7 days of grace, then only additions are refused; nothing that exists is cut. During the grace, additions stop at a ceiling, the cap and a fifth more ([ADR-0106](0106-asset-grace-ceiling.md)).

Today the six premium modules already live in `bastionos-premium`, but the
Basic and Standard functions are in the core: `internal/sso` (OIDC, SAML),
`authz/custom.go` and `api/customroles.go` (custom roles),
`db-gateway/internal/mssql` and `workbench/oracle*.go` (SQL Server,
Oracle), `services/access-relay` and `services/relay-entry` with
`api/relays.go`, `api/relayguard.go`, `auth/relay.go` (remote gateways,
relay portal), `internal/auditexport` (Loki, Elasticsearch, OpenSearch,
Syslog, JetStream), `api/supervision.go` and `authz/supervision.go` (live
supervision), the creation of a second organization, and the recording
purge settings. None of them checks an edition. They are used and tested;
an installation using them must not regress.

## Decision

### 1. The license carries the edition and the asset cap, signed

- `edition` takes `community`, `basic`, `standard` or `ultimate`.
  `pro`, `business` and `enterprise` are still **read** (licenses already
  issued, development ones included) as `basic`, `standard` and `ultimate`;
  the Control Center no longer issues them.
- A new signed field `max_assets`: the cap on assets in the bastion, `0`
  meaning unlimited. It is required for `basic` (50) and `standard` (500),
  and must be 0 for `community` and `ultimate`; a legacy license, which
  carries none, has the cap of the edition it reads as (`pro` 50,
  `business` 500, `enterprise` unlimited; amended after the penetration
  test of 2026-11-25, PT2-02). The verifier refuses a license whose cap does not
  match its edition, so the cap cannot be raised without the Control
  Center's signature.
- The functions an edition opens are a table compiled into the core
  (`license.Features(edition)`), not a list in the license: a feature is
  `sso`, `custom-roles`, `oracle`, `sqlserver`, `remote-gateways`,
  `siem-export`, `multi-org`, `supervision`, `long-retention`... The
  `modules` list stays as it is (ADR-0075).
- Seats stay as they are: the seat fields and the local count of
  privileged users are kept, read and shown. Whether the Enterprise
  editions also carry a (large) user limit is not decided here; until it
  is, the new editions carry no seat limit and nothing is refused for
  seats.
- `GET /system/license` and a new `features` list in
  `GET /orgs/{orgId}/modules` tell the console what is open, for its menus.

### 2. What the edition controls, and what it never cuts

- **Asset cap**: the core counts every asset of every organization (active
  or disabled, not deleted). Above `max_assets` the start of the overage is
  stored (`asset_overage_since`, a migration on `installation_license`);
  7 days later creating an asset or importing a new one (Infrastructure
  Discovery) answers 403
  `ASSET_LIMIT_REACHED`. Connections, sessions, audit, MFA, existing
  assets and their changes keep working. Going back under the cap ends the
  overage; removing and importing a license again does not restart it.
- **A closed feature refuses its new changes.** Operations marked
  `x-bastionos-edition-feature` in the contract (creating or changing an
  identity provider, a custom role, a site connector or a relay, a SIEM
  destination, a supervision link, watching a connection live) answer 403
  `EDITION_REQUIRED` with `feature` and `edition`. So does a second
  organization (`multi-org`), and setting an asset to Oracle or SQL Server.
  Reads are never refused, deleting and disabling stay allowed, and an
  existing Oracle or SQL Server asset keeps its connections.
- **At expiry** (product owner, 2026-11-24), once the grace period is over
  the features close (`features` is empty, `limited: expired`):
  - **single sign-on** stops: no provider button, and a redirect brings
    back `EDITION_REQUIRED`. Local accounts (password and MFA) and directory
    (LDAP) sign-in still work, so an administrator still signs in and can
    give users of an identity provider a local password, which then
    signs them in;
  - **HA** goes on with the primary node alone, without failover (the HA
    module, with its own entitlement check);
  - **the other Enterprise functions** stay readable, without new
    configuration or actions;
  - **never touched**: open sessions, the audit, recordings, the data;
  - the console warns administrators 30 days before the end, during the
    grace period and after it.
  A license that never opened a feature behaves the same.
- **Recording retention** (product owner, 2026-11-24): Community keeps
  recordings 90 days. The purge then applies only to recordings that
  **started after** the upgrade that brings this rule (the upgrade stores
  its date); no recording made before is ever deleted by it. Standard and
  above set any retention, or none.
- Without a license the installation is Community.

### 3. The code of Enterprise functions leaves the core

- The core keeps the **extension points**: an interface per function in
  `services/<service>/internal/ext` (for example `ext.SSO`, `ext.Relays`,
  `ext.AuditSinks`, `ext.DatabaseProtocols`), a registry that the service's
  `main` fills, and the behavior of an empty registry, which is the
  Community one: the operation answers `EDITION_REQUIRED`, the console hides
  the menu, the gateway does not offer the protocol.
- The OpenAPI contract stays whole in the core, Enterprise operations
  included and marked `x-bastion-edition`: a public contract is not a
  function, and one contract keeps one generated client and one
  validation. The core's handlers of those operations only check the
  edition and call the extension.
- The implementations move to `bastionos-premium/enterprise/<service>`,
  a Go module whose path is
  `github.com/su2626/bastionos/services/<service>/enterprise`. Nested under
  the core's path, it may import the core's `internal` packages (as
  `golang.org/x/tools/gopls` does with `x/tools`), so nothing in the core
  has to become a public API to move a function out. It builds only against
  the same core version, through a `go.work` that the premium CI makes from
  a checkout of the core at the tag it builds.
- `services/access-relay` and `services/relay-entry` are whole services:
  they move as they are to `bastionos-premium/services/`.
- The schema stays in the core: migrations 0001 to 0074 are applied on
  every installation and are never renumbered or removed. The tables of
  Enterprise functions stay, empty in Community. A new table needed only by
  an Enterprise function goes in a migration of the premium repository,
  recorded in its own table (`enterprise_schema_migrations`), applied by the
  Enterprise images after the core's.
- Tests move with the code. The core keeps the tests of its extension
  points and of `EDITION_REQUIRED`; the premium CI runs the moved tests
  against the core.

### 4. Two sets of images

- The core publishes the Community images, as today (ADR-0094).
- The premium repository publishes `controlplane-enterprise`,
  `db-gateway-enterprise`, `access-relay` and `relay-entry`, private, built
  from the same core tag: the same binary plus the registered extensions.
  An Enterprise image without a license or with a lower edition behaves as
  the edition the license gives; it is never less than Community.
- The installer asks for the edition, or reads it from the license file,
  and picks the images. Switching an installation from Enterprise images to
  Community ones keeps the data; SSO sign-in, relays, SIEM export and
  Oracle/SQL Server then stop, local and LDAP sign-in keep working. The
  upgrade notes say so.

### 5. Against bypassing the license

No self-hosted software is impossible to crack: whoever runs the binary can
patch it. The aim is that a bypass needs real work, is never a setting, and
is never possible from the open core alone.

- **The open core holds no Enterprise code.** Patching the Community build
  to say "ultimate" opens empty extension points: there is no SSO, relay,
  Oracle or SQL Server code to turn on.
- **The Enterprise images are private**, and no customer gets a registry
  token: they come as a signed archive (see the amendment below), whose
  links the Control Center hands out, 15 minutes at a time, only for a
  valid Enterprise license bound to the installation that asks.
- **Every Enterprise binary verifies the license itself** (control plane
  extensions, `db-gateway-enterprise`, `access-relay`, `relay-entry`, the
  modules): Ed25519 signature over the exact bytes against the root keys
  compiled into it, the trust registry and its version. It does not trust
  the core's word; patching one binary leaves the others refusing.
- **A license is bound to an installation** (`instance_binding`, the
  installation ID made at the first start): the Control Center always fills
  it for the new editions, and a license of another installation is
  refused. Moving to new hardware is a new license from the portal.
- **Moving the clock back is detected.** The installation keeps the latest
  time it has seen (in the database, and signed in each audit checkpoint);
  a clock more than a day behind it counts as expired for the license, and
  is shown and audited. A license imported with an `issued_at` in the future
  is refused.
- **The asset cap and the edition are signed**; changing a byte of the
  license breaks its signature.
- At the end of the work a documented bypass attempt is made and kept in
  `docs/security/`: a patched Community core claiming Enterprise, a license
  with a changed byte or edition, a license replayed on another
  installation, the clock moved back.

### 6. From Community to Enterprise in place, and back

A customer on Community who buys Enterprise neither reinstalls nor loses
anything:

1. The license is imported in the console (*Settings > License*) or with
   `bastionos license import FILE` on the host. The core verifies it and
   stores it, as today; its edition is shown at once.
2. `bastionos upgrade --edition enterprise` sends the stored license and
   the installation ID to the Control Center, downloads the archive it
   links to (or takes the files downloaded from the customer portal,
   `--bundle DIR`), checks the manifest's signature and the archive's
   digest, loads it and swaps the Community images for the Enterprise
   images **of the same version**, then
   adds the containers of the edition (`access-relay`, `relay-entry`, the
   modules of the license). It takes the usual backup first and restarts
   one service at a time, as an upgrade does.
3. The Enterprise control plane applies the premium migrations, which only
   add (tables, columns with defaults); the core's are already applied.
4. Nothing to configure again: the assets, accounts, policies, recordings,
   audit chain and second factors are the same rows.

Back to Community (license expired after its grace, or removed): no data
is deleted and no migration is reverted. Under Enterprise images, the
installation behaves as decided for expiry (§2). `bastionos upgrade --edition community`
puts the Community images back; the Enterprise tables stay, unused, and are
used again if a license is imported later.

The core's CI tests the round trip with a development license: Community
with data, license imported, Enterprise images, an SSO provider and a
second organization created, license removed, Community images again;
every asset, session, recording and audit event is still there and the
audit chain still verifies.

### 7. The console

The console's Enterprise pages stay in the core for now, hidden by
`features`; the console is the same for every edition. Before the core is
opened, they move to a bundle of the premium repository that the
Enterprise control plane serves and that the console loads by route
(a decision to take then, not now).

### 8. Order of the work

Each step is its own pull request, mergeable on green CI, with no
regression for an installation that uses the function:

1. License: editions, `max_assets`, `Features`, the asset cap and its
   grace, the binding to the installation, the clock check; the Control Center issues the new editions.
2. Edition controls: `EDITION_REQUIRED` on each Enterprise operation,
   `features` for the console, code still in the core.
3. Enterprise build: `internal/ext`, the empty registries, the
   `enterprise/` modules and their CI and images in the premium repository;
   `bastionos upgrade --edition` and the round-trip test of §6.
4. One move per function: SSO; remote gateways and relay portal; Oracle and
   SQL Server; SIEM export; supervision; custom roles; organizations;
   long retention.
5. The core's engineering rules, docs and STATUS: what Community is.
6. The documented bypass attempt of §5.

## Alternatives considered

- **Keep everything in the core and only check the license** (open core
  with Enterprise code in the open repository): the code of every paid
  function would be published with the core and removing a check would be
  enough. Kept only as step 2, the transition.
- **Enterprise functions as separate services** (the ADR-0075 way):
  right for modules that sit beside the core, wrong for SSO in the sign-in
  path, custom roles in every authorization, or a wire protocol in the
  database gateway: each would need a network hop on the hot path and a
  large public API.
- **A public extension API** (`pkg/` packages in the core instead of the
  nested module path): cleaner in the long run, but every moved function
  would first need its store, audit and authorization reshaped into a
  public API. It can come later, without changing the images.
- **Build tags in the core** (`//go:build enterprise`): the code would
  still be in the core repository.

## Consequences

- The core no longer holds the code of a paid function once step 4 ends;
  it can be opened then, with its schema and its contract.
- The premium repository becomes a build of the core: every core release
  has a matching premium release, and a core change that breaks an
  extension fails the premium CI. The premium CI checks out the core at a
  tag or at `main`.
- The engineering rules of both repositories that put SSO in Community and
  forbid an asset cap are replaced by these editions (step 5).
- Not decided here: the license of the core, a
  user limit in the Enterprise editions, the console bundle of §7.

## Amendment (2026-11-24): a signed archive, no registry

Decided by the product owner: no customer registry. bastionos-premium's CI
writes, for each version (and for main), an archive of the Enterprise
images (`docker save`), a manifest (`version`, `archive`, `sha256`,
`images` with their Docker image IDs) and a cosign signature of the
manifest under the release key, to the private Cloudflare R2 bucket
`bastionos-releases` (`enterprise/<version>/`). The Control Center
(its ADR-0008) checks the license and answers presigned links that live
15 minutes, 20 per license per hour, each audited.

- `controlplane license show` prints the installation ID, the edition the
  license gives now and the stored document; `controlplane license release
  fetch|verify` asks the Control Center (`BASTION_CONTROL_CENTER_URL`,
  `https://control.bastion-os.com` by default) and verifies the files:
  the manifest's ECDSA P-256 signature against the release key compiled
  into the running control plane (the same as
  bastionos-premium's `enterprise/release-signing.pub`), a manifest of the
  version asked for only (an older signed archive does not pass for a newer
  one), then the archive's SHA-256. Nothing is loaded before.
- `bastionos upgrade --edition enterprise [--bundle DIR]` fetches and
  verifies first, so a refusal (no license, expired, revoked, another
  installation) changes nothing and the installation keeps running; then
  the usual backup, `docker load`, the loaded image checked against the
  manifest's ID, and `compose.enterprise.yaml` (the control plane, its
  migration job and retention jobs on the Enterprise image, never pulled).
  If the stack does not become healthy, the previous configuration is put
  back and started. `--edition community` takes the overlay out.
- `bastionos upgrade VERSION` on an Enterprise installation fetches the
  archive of the new version before touching anything: an expired license
  gets no new version, and what is installed keeps running.
