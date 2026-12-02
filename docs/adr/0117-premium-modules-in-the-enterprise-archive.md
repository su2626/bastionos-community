# ADR-0117: The premium modules come in the Enterprise archive

- Status: Accepted (2026-12-01)
- Date: 2026-12-01
- Builds on: [ADR-0075](0075-premium-modules-and-module-grants.md),
  [ADR-0098](0098-community-core-and-enterprise-build.md) §6,
  [ADR-0111](0111-no-enterprise-code-in-the-core.md)

## Context

The acceptance run of the six premium modules on 1.4.1 (Access Workflow,
Secrets Autopilot, Infrastructure Discovery, Compliance Center,
Operations & HA, Security Intelligence) passed, but the signed Enterprise
archive in the release bucket held only the Enterprise control plane and
gateways. The module images were published only to the private packages
of `ghcr.io/su2626/bastionos-premium`, which no customer can read (the
product owner chose no customer registry, 2026-11-24). A Standard or
Ultimate customer could not run the modules they paid for. ADR-0098 §6
already said that `bastionos upgrade --edition enterprise` "adds the
containers of the edition (... the modules of the license)"; nothing did.

Two more gaps came with it: `bastionos install` asked "Premium modules?"
and then pulled the private packages, which fails for a customer; and
`bastionos backup` saved the `bastionos` database only, not the modules'
databases.

## Decision

1. **In the archive.** The premium CI builds the six module images for
   each version as `bastionos/<module>-enterprise:<version>` and puts them
   in `bastionos-enterprise-<version>.tar.gz` with the other Enterprise
   images, listed in the signed manifest. The name keeps the manifest
   check of earlier control planes (`bastionos/*-enterprise:<version>`),
   so a 1.4 installation verifies and loads a 1.5 archive. One archive for
   the three editions, as before: the license, not the archive, says what
   runs.
2. **The modules of the license, and only those.** `license show` gives
   the modules the stored license names (`modules`, sorted; an expired
   license keeps its modules, which then serve read-only as before).
   Once the stack runs, `bastionos upgrade --edition enterprise`,
   `bastionos upgrade` and `bastionos apply` ask the running control plane
   for them and start those, and stop the others (their databases are
   kept). They are what the control plane entitles (`State.Entitled`), so
   a module never runs that would only answer "not entitled". A license
   imported in the console takes effect at the next `bastionos apply`.
3. **Compose.** `compose.enterprise-modules.yaml`, on top of
   `compose.premium.yaml` and `compose.enterprise.yaml`, runs the loaded
   images (`pull_policy: never`, no build) with
   `scale: ${BASTION_MODULE_<MODULE>_SCALE}` (1 or 0) and gives the control
   plane `BASTION_MODULE_URLS` for the running modules only. The CLI adds
   it to `COMPOSE_FILE` only on an Enterprise installation that holds the
   six images (`BASTION_ENTERPRISE_MODULES_IMAGES=yes`); an archive without
   them (before 1.5) or a `--dev-image` runs no module, as before. The
   modules' certificates (`spiffe://bastionos/module/<id>`), the discovery
   seal key and their databases were already made by `dev-secrets.sh` and
   `premium-db`.
4. **Install.** `bastionos install` no longer asks about the premium
   modules; its summary tells how to get them (import the license, then
   `bastionos upgrade --edition enterprise`). A license is bound to the
   installation ID, which exists only once installed, so the installer
   cannot take the license itself. `BASTION_INSTALL_PREMIUM=yes` still
   takes the modules from the premium registry, for development.
5. **Backup.** `bastionos backup` also dumps each module database that
   exists (`modules/<db>.dump`); `bastionos restore` creates and restores
   them before any module starts, and refuses a module database that
   already holds tables.

## Consequences

- An Enterprise customer gets the modules with the archive, offline too
  (`--bundle`), without any registry access; the archive grows by the six
  module images.
- The Control Center must name the modules in each Standard and Ultimate
  license (`modules`): the core does not derive them from the edition.
- Helm installations still take the module images from a registry
  (`modules.*` values); loading them from the archive there is not done.
- The second control plane of `compose.ha.yaml` does not get
  `BASTION_MODULE_URLS`: the modules answer through the first one.
