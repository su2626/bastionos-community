# ADR-0113: Community has one organization, made at installation

- Status: Accepted (asked by the product owner, 2026-11-29)
- Date: 2026-11-29
- Builds on: [ADR-0098](0098-community-core-and-enterprise-build.md),
  [ADR-0111](0111-no-enterprise-code-in-the-core.md)

## Context

Community has one organization and several organizations are Enterprise
Standard (`multi-org`). Until now the core let an installation
administrator create organizations through `POST /orgs` and refused the
second one when the license did not open `multi-org`: the limit was a
count in the core, which a fork of the public core removes with one line.
The product owner asked on 2026-11-29 that this limit, like high
availability (ADR-0114), leave the core before it is published.

## Decision

1. **The organization of a Community installation is made at installation.**
   Migration 0082 creates the organization `main` ("Main") when the
   installation has none but the system organization. An installation
   that already has its organization keeps it as it is. Its administrators
   rename it as before (`PATCH /orgs/{id}`).
2. **Creating organizations is the Enterprise build's.**
   `api.Server.Organizations` (an `OrganizationCreator`) is set by the
   Enterprise build only. Without it `POST /orgs` answers
   `EDITION_REQUIRED` (`multi-org`, Standard) whatever the license, as for
   every function a build does not hold (ADR-0111 §2). With it the
   license gate applies as before.
3. **What stays in the core.** Listing, reading, renaming, disabling and
   re-enabling organizations, their members and role bindings, and
   row-level security per organization (ADR-0004): an installation that
   goes back to Community keeps every organization it has, readable and
   administrable. `iam.CreateOrganizationTx` stays in the core, as the
   storage of an organization; the Enterprise build calls it.

## Consequences

- A fork of the core that wants several organizations must write their
  creation and the console's flow for it: the core has no API path that
  makes a second one.
- A fresh installation, Community or Enterprise, has the organization
  `main` from its first start; the console's first step is to rename it
  rather than create it.
- The core's tests that create organizations through the API declare the
  Enterprise build's creator (`enterprise_fixtures_test.go`); the Enterprise
  build's tests check the creation with a Standard license and its refusal
  with a Basic one.
- **Correction (2026-11-30, migration 0085).** Before 1.3.0 a fresh
  installation had only the system organization, and some worked in it:
  0082 then gave them an empty `main`, which the console opened. 0085
  disables `main` when the system organization holds assets and `main`
  holds no asset, member or role binding; the system organization is
  then the installation's organization.
