# ADR-0159: The asset cap of a license is chosen at issuance, the edition's by default

- Status: Accepted
- Date: 2026-12-21
- Amends: [ADR-0098](0098-community-core-and-enterprise-build.md)

## Context

ADR-0098 signs `max_assets` in the license and requires it to be the
edition's cap: 50 for Basic, 500 for Standard, 0 (unlimited) for Ultimate.
A customer who needs Basic with 80 assets, or Standard with 1 000, cannot
be licensed without changing edition. The product owner wants the edition
to preset the license (its cap and its modules) and the issuer to be able
to change it when needed.

## Decision

- A Basic, Standard or Ultimate license may sign any `max_assets` from 0
  (unlimited) to 1 000 000 (`license.MaxAssetsCap`). The edition's cap
  (`EditionMaxAssets`) stays the default the Control Center fills in.
- A Community license still signs no cap (`max_assets` 0). The legacy
  editions are unchanged: no `max_assets`, the cap of the edition they
  read as.
- The cap is still signed, still counts every asset of the bastion, and
  the overage rules (7 days, then additions refused, nothing cut; grace
  ceiling of a fifth more, at least 5) apply to the chosen cap.
- The Enterprise features stay the edition's (`license.Features`): only
  the cap and the premium modules, already listed in the license, are
  chosen at issuance.

## Consequences

- A license whose cap is not its edition's is refused as invalid by a
  bastion older than this change. The Control Center says so when the cap
  differs from the edition's.
- Nothing to migrate: licenses already issued carry the edition's cap,
  which stays valid.
