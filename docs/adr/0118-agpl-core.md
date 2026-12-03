# ADR-0118: The core under the GNU AGPL v3

- Status: Accepted (2026-12-03)
- Date: 2026-12-03
- Supersedes: [ADR-0112](0112-business-source-license.md) (the core under
  the Business Source License 1.1)
- Builds on: [ADR-0098](0098-community-core-and-enterprise-build.md)
  (Community core and Enterprise build),
  [ADR-0111](0111-no-enterprise-code-in-the-core.md) (no Enterprise code
  in the core)

## Context

Since 1.3.0 the core (`bastionos`, the Community edition) has been
published under the Business Source License 1.1 (ADR-0112). The BSL is not
an open source license: the site and the documentation had to say "source
available", several self-hosting directories refuse it, and a reader has to
study its Additional Use Grant before installing. The protection it adds is
small: the Enterprise functions are not in the core (ADR-0111), so what a
competitor could take is Community, which is free anyway.

On 2026-12-03 the product owner chose the model of open core projects such
as Bitwarden: the core under the GNU Affero General Public License v3, the
Enterprise build and the Control Center under a commercial license.

## Decision

### 1. The license

- `LICENSE` is the GNU Affero General Public License, version 3, its text
  unchanged. The SPDX identifier is `AGPL-3.0-only`: a later version of
  the AGPL applies only if the Licensor decides so.
- Copyright: Lefeuvre IT Systems.
- It applies from version 1.5.2. Versions 1.3.0 to 1.5.1 were published
  under the BSL 1.1 and stay so as published; their code is in 1.5.2 and
  later under the AGPL.
- The product, the site and the documentation may now say **open source**
  for the Community edition. The Enterprise build is never called open
  source.

### 2. What the AGPL does not cover

- The Enterprise build (`bastionos-premium`), the premium modules and the
  Control Center are not published and stay under the commercial license
  of Lefeuvre IT Systems. Its images are private and its archives signed
  (ADR-0098 §4).
- The trademark "BastionOS" and its logo are not licensed
  (`TRADEMARKS.md`, AGPL §7 e): a fork that is distributed or offered as a
  service takes another name.
- Third-party dependencies keep their own licenses (`go.mod`,
  `web/package.json`, `docs/legal/THIRD-PARTY-LICENSES.md`).

### 3. The Enterprise build and contributions

The Enterprise build links the core with code that is not published. That
is possible only because Lefeuvre IT Systems holds, or is licensed, every
right in the core: it licenses the core to itself under other terms.
Hence:

- Every contributor accepts the contributor license agreement (`CLA.md`,
  version 1.1) before a first change is merged: copyright stays with the
  contributor, who grants Lefeuvre IT Systems a license to distribute the
  contribution under any terms, including the AGPL and the commercial
  licenses of the Enterprise editions.
- No third-party code under the GPL or the AGPL is linked into the core,
  as before (`docs/legal/THIRD-PARTY-LICENSES.md` §1): it would bind the
  Enterprise build too. Separately deployed services (Grafana, MinIO) are
  unchanged.

The dependencies of 1.5.1 were checked on 2026-12-03: the Go modules
linked into the binaries are under Apache-2.0, BSD, MIT, ISC or MPL-2.0
(none marked "Incompatible With Secondary Licenses"), the console's
runtime packages under MIT, and its fonts under the SIL OFL 1.1; the
bundled services (PostgreSQL, OpenBao MPL-2.0, NATS, Valkey, SeaweedFS,
guacd) run as separate programs. All are compatible with the AGPL v3.

### 4. Users over a network (AGPL §13)

The AGPL asks that the users of a modified version reached over a network
can obtain its source. The official images are not modified versions, but
the console says what license it runs under and where its source is: the
License page links to `github.com/su2626/bastionos-community`. A fork that
changes the core and offers it to users over a network must point to its
own source.

### 5. File headers

Each source file of the core starts with:

    // SPDX-License-Identifier: AGPL-3.0-only
    // Copyright (c) 2026 Lefeuvre IT Systems

(`#` for shell, YAML and Dockerfiles; generated files and vendored data
excepted). `scripts/license-headers.sh --check` runs in CI. Image labels
say `org.opencontainers.image.licenses="AGPL-3.0-only"`. The OpenAPI
contract names the same license.

### 6. Releases

The AGPL names no version and no date: `scripts/release-license.sh` is
removed and `scripts/release-check.sh` no longer reads `LICENSE`. CI checks
that `LICENSE` is the AGPL v3; `scripts/public-snapshot.sh` refuses a
public copy whose `LICENSE` is something else, and no longer refuses the
words "open source".

## Consequences

- Anyone may run, study, change and redistribute the core, including to
  offer it as a service, provided that the changes are published under the
  AGPL to those who receive the program or use it over a network.
- The limits that the core itself enforces in Community (one organization,
  ADR-0113 and ADR-0116; one instance of each service, ADR-0114) can be
  removed by a fork: the BSL forbade using such a copy, the AGPL does not.
  What protects the Enterprise editions is the absence of their code in
  the core (ADR-0111), the trademark, and the official signed images and
  archives, which open nothing without a license signed by the offline
  root `root-2026` (ADR-0081).
- A competitor can host the core as a service; it must then publish its
  changes, and cannot call it BastionOS.
- A contribution is merged only once its author has accepted the CLA.
