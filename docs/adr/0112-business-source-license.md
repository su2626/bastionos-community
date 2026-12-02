# ADR-0112: The core under the Business Source License 1.1

- Status: Accepted (decided by the product owner, 2026-11-29)
- Date: 2026-11-29
- Builds on: [ADR-0098](0098-community-core-and-enterprise-build.md)
  (Community core and Enterprise build),
  [ADR-0111](0111-no-enterprise-code-in-the-core.md) (no Enterprise code
  in the core)

## Context

The product owner wants to publish the core (`bastionos`, the Community
edition) with its source available, without letting anyone sell it as a
competing product, and without giving the Enterprise editions away
(ADR-0111). The AGPLv3 first considered (ADR-0098) allows a competitor to
host the core as a service as long as it publishes its changes. On
2026-11-29 the product owner chose the Business Source License 1.1, a new
Change Date for each version, and a contributor licence agreement rather
than a DCO.

## Decision

### 1. The license

`LICENSE` is the Business Source License 1.1, its text unchanged, with:

- **Licensor**: Lefeuvre IT Systems.
- **Licensed Work**: `BastionOS Community X.Y.Z`, the version of the tree.
- **Additional Use Grant**: production use is free, for one's own
  organization and for the clients whose systems one administers; what is
  not allowed is offering the core, or a product or service derived from
  it, to third parties as a bastion, privileged access management or access
  gateway product or service that competes with BastionOS. The grant does
  not cover a copy whose license checks (edition, features, limits) were
  removed or circumvented, nor the use of what those checks withhold
  without a license key (product owner, 2026-11-29): the limits still
  written in the core (one organization; high availability until it moves
  to premium) are protected by the license, the rest by the absence of
  the Enterprise code.
- **Change Date**: four years after the version's release date. Each
  version has its own: for example, a 1.2.0 released on 2026-12-01
  becomes Apache-2.0 on 2030-12-01, and a 1.5.6 released later becomes
  Apache-2.0 four years after its own date. Moving from one version to the next does not restart anything for
  the earlier version: each one opens on its own date.
- **Change License**: Apache License 2.0 (compatible with GPL 3.0, as the
  BSL's covenants require).

The BSL is not an open source license: the product, the site and the
documentation say **source available** ("source disponible"), never "open
source".

### 2. Each version's Change Date, checked before its tag

`scripts/release-license.sh X.Y.Z` writes the Licensed Work and the Change
Date from the CHANGELOG's date of X.Y.Z. `scripts/release-check.sh`, run by
the tag workflow and on every tag, refuses a version whose `LICENSE` does
not name it, or whose Change Date is not four years after its date. On
`main` between releases, `LICENSE` names the last version prepared.

### 3. What the license does not cover

- The Enterprise build (`bastionos-premium`) is not published; its images
  are private and its archives signed (ADR-0098 §4).
- The trademark "BastionOS" and its logo are not licensed (`TRADEMARKS.md`):
  a fork must take another name.
- Third-party dependencies keep their own licenses (`go.mod`,
  `web/package.json`).

### 4. Contributions

A contributor signs the contributor licence agreement (`CLA.md`) before a
first change is merged: copyright stays with the contributor, who grants
the Licensor a perpetual license to the contribution, including the right
to license it under other terms (the Enterprise build, the Change
License). The CLA bot or a signed copy is recorded per contributor
(`CONTRIBUTING.md`).

### 5. File headers

Each source file of the core starts with an SPDX header:

    // SPDX-License-Identifier: BUSL-1.1
    // Copyright (c) 2026 Lefeuvre IT Systems

(`#` for shell, YAML and Dockerfiles; generated files and vendored data
excepted). `scripts/license-headers.sh --check` runs in CI. Image labels
say `org.opencontainers.image.licenses="BUSL-1.1"`.

## Consequences

- A fork may read, change and run the core in production, and may not sell
  it as a competing bastion; after each version's Change Date, that version
  is Apache-2.0 for everyone.
- What a fork gets is Community: the Enterprise functions are not in the
  core (ADR-0111), and no official image opens them without a license
  signed by the offline root `root-2026` (ADR-0081).
- Releasing a version needs `scripts/release-license.sh`; the tag is refused
  otherwise.
