# ADR-0106: A ceiling on assets during the grace of an overage

- Status: Accepted (the product owner left the recommended choice to the
  team, 2026-11-25)
- Date: 2026-11-25
- Amends: [ADR-0098](0098-community-core-and-enterprise-build.md)
  (Community core and Enterprise build), whose 7 days of grace bounded
  additions in time only
- Found by: the penetration test of 2026-11-25, PT2-I2
  ([PENTEST-2026-11-25](../security/PENTEST-2026-11-25.md))

## Context

The asset cap of an edition is the number of assets of the whole bastion
(Basic 50, Standard 500; Community and Ultimate unlimited). Over the cap,
ADR-0098 gives 7 days of grace, then refuses additions; nothing that
exists is ever cut. During those 7 days nothing bounded the additions:
an installation could import thousands of assets (the API, Infrastructure
Discovery), let the grace end, and keep them all, since existing assets
are never disabled. The grace is meant to let a customer finish an
onboarding or a migration while the larger edition is ordered, not to
buy a larger edition's worth of assets.

## Decision

- **A ceiling.** During the grace, additions are accepted while the
  bastion holds fewer assets than `AssetGraceCeiling(cap)`: the cap and
  a fifth more, at least 5 more. Basic: 60. Standard: 600. Once the
  ceiling is reached, adding an asset is refused at once with
  `ASSET_LIMIT_REACHED`, as after the grace.
- **What does not change.** Nothing that exists is cut, disabled or
  hidden, at the ceiling or after the grace: access, sessions, audit and
  recordings go on. Deleting or disabling assets below the ceiling (or
  the cap) opens additions again. A replay of a committed creation
  (idempotency key) is not an addition. No cap, no ceiling.
- **Shown.** `GET /system/license` returns `assets.ceiling`; the License
  page says up to how many assets the grace allows and, at the ceiling,
  that additions are refused.
- **Why a fifth.** Small enough that the grace cannot stand in for the
  next edition (Basic 60 is far from Standard's 500), large enough for a
  site or a subnet added during a migration; the minimum of 5 keeps it
  useful for small caps. It is a constant of the core, not of the
  license: changing it needs a new version, not a new license.

## Alternatives considered

- **No ceiling** (ADR-0098 as it was): the time limit alone lets the
  grace be used to load assets without bound.
- **Refusing at the cap, no grace**: blocks a customer in the middle of a
  migration for a few assets; ADR-0098 chose a grace on purpose.
- **A ceiling in the license** (`max_assets_grace`): one more field to
  sign and check for a value that does not depend on the customer.

## Consequences

- An installation over its cap can add at most a fifth more during the
  grace; the License page and the API say how far.
- Concurrent creations check the count before their transaction commits:
  a burst may pass the ceiling by the number of creations in flight, as
  the cap itself.
