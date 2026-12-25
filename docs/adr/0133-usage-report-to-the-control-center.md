# ADR-0133: Usage report to the Control Center

- Status: Accepted (asked for by the product owner, 2026-12-16; the design
  left to the team)
- Date: 2026-12-16
- Amended by: [ADR-0162](0162-daily-contact-and-automatic-revocation.md)
  (the answer to a connected license is signed and has effects)
- Related: [ADR-0098](0098-community-core-and-enterprise-build.md)
  (editions, asset caps, the license as the credential towards the
  Control Center), [ADR-0107](0107-newer-release-in-the-console.md)
  (outbound calls and air-gapped installations),
  [ADR-0128](0128-background-tasks-page.md) (background tasks); the
  Control Center's ADR-0009 (the receiving side)

## Context

The vendor sells Enterprise editions by asset cap (Basic 50, Standard 500,
Ultimate unlimited) and never learns how many assets or users a customer
has, nor whether an installation still runs. The licensing architecture asks
for low-data telemetry with explicit counts, and for a way for
installations without Internet access.

## Decision

- **What.** Once a day the control plane posts to
  `BASTION_CONTROL_CENTER_URL` (default `https://control.bastion-os.com`)
  `/usage/v1/reports` a document `{format: 1, license, installation_id,
  measured_at, version, privileged_users, assets, organizations}`:
  the stored license byte for byte (the Control Center's credential, as for
  `bastionos upgrade --edition`), and three counts, the same the license
  uses: seats (`CountSeats`), every asset of the bastion (the asset cap's
  count), active organizations. No name, address, host, command or secret.
- **Who.** Only an installation holding a verified license of an
  Enterprise or legacy edition. Community, or a license that no longer
  verifies, sends nothing at all.
- **When.** 5 to 15 minutes after start, then every 24 hours with up to an
  hour of jitter; an hour (plus jitter) after a failure. Each run is the
  `usage_report` background task.
- **Off.** `BASTION_USAGE_REPORT=false`. Unset, it follows
  `BASTION_UPDATE_CHECK`, so an air-gapped installation (whose installer
  writes `BASTION_UPDATE_CHECK=false`) makes no outbound call. There,
  `bastionos usage export [file]` (`controlplane license usage export`)
  writes the same document to a file, which the customer uploads in the
  portal.
- **Effect.** None on the installation. The answer says what the Control
  Center knows of the license (`valid`, `superseded`, `revoked`,
  `expired`, `not_yet_valid`), logged when not valid; the asset cap and its
  grace are enforced from the license, offline, as before. A failure is
  logged and retried, never more.

## Consequences

- The vendor sees users, assets and organizations per installation and the
  installations that stopped reporting; the customer sees the same in the
  portal.
- The report is not signed by the installation: it holds no key the vendor
  could trust. The counts are declared figures; the license remains what
  enforces an edition.
