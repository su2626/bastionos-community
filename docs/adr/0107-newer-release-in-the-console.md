# ADR-0107: A newer release, told in the console

- Status: Accepted (asked for by the product owner, 2026-11-27; the design
  left to the team)
- Date: 2026-11-27
- Related: [ADR-0095](0095-one-line-installer.md) (installer),
  [ADR-0098](0098-community-core-and-enterprise-build.md) (editions)

## Context

Administrators learn of a new BastionOS version only by looking for it.
The product owner asked for the console to say so beside the control
plane's status, with the command that installs it. A bastion is a
sensitive host: some run without Internet access, and none should tell a
third party more about itself than it has to.

## Decision

- **Where the latest version is read.** `BASTION_LATEST` of the public
  installer (`install.sh` of `bastionos-install`), the line
  `bastionos upgrade` with no version reads since 1.1.1, and the one
  `curl … | sudo bash` installs. It moves at each release only once the
  images and the Enterprise archive are published
  ([RELEASING](../deployment/RELEASING.md)), so the console never names
  a version that cannot be installed yet. One source for Community and
  Enterprise: an Enterprise upgrade fetches its archive through the
  Control Center with the same command. `BASTION_LATEST_URL` (https://)
  replaces the address, for a mirror.
- **The control plane checks, never the browser**: a few minutes after
  start, then every 12 hours with up to an hour of jitter (an hour after
  a failure). Nothing is cached on disk; each replica of an HA pair checks
  for itself. The request is a bare `GET` with `User-Agent: BastionOS`:
  no identifier, no version, no license, no query string. The host sees
  the address it comes from, as for any download.
- **Validated before shown.** Only a release `X.Y.Z` (no pre-release,
  no leading zero, at most 256 KiB read); anything else is a failed
  check. What the console shows is a hint: `bastionos upgrade` checks the
  signatures of what it installs whatever this said.
- **Off without Internet access.** `BASTION_UPDATE_CHECK=false` (Compose)
  or `controlplane.updateCheck.enabled=false` (Helm): no outbound call at
  all. The installer writes it for an air-gapped installation, and
  `bastionos apply` adds it to an air-gapped installation of an earlier
  version. Development builds never check.
- **Who sees it.** `GET /system/updates` needs `installation:license:read`,
  those who manage the installation's license and version, and only
  answers what the background check found. The console shows a reversed
  chip `↑ X.Y.Z disponible` in the top bar of both layouts, the same
  beside the control plane's version on the dashboard, and a Version
  section on the License page with the command `bastionos upgrade X.Y.Z`
  to copy, when the check is pending, failed or off, and why.

## Consequences

- No new state, migration or permission.
- The release procedure is unchanged: moving `BASTION_LATEST` in
  `bastionos-install` tells every installation that checks within about
  half a day.
- An attacker controlling the installer's address can at most show a
  false version number; installing still verifies the signatures.
