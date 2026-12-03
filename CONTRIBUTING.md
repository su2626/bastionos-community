# Contributing to BastionOS

Thank you for your interest. BastionOS Community is open source, under
the [GNU Affero General Public License v3](LICENSE) (ADR-0118): you may
run, study, change and redistribute it, including in production.

## Before you start

- **Security issues are not reported here**: see [SECURITY.md](SECURITY.md).
- For a bug, open an issue with the version, the deployment and the steps
  to reproduce. For a change larger than a fix, open an issue first so we
  can agree on the approach: the architecture decisions are in
  [docs/adr](docs/adr).
- The Enterprise functions (single sign-on, SCIM, RADIUS, audit export to a
  SIEM, custom roles, supervisors, remote gateways, SQL Server and Oracle
  Database, and the others of ADR-0098) are not in this repository and are
  not accepted here (ADR-0111).

## Contributor License Agreement

Before your first pull request is merged, you accept the
[CLA](CLA.md) by commenting on it as the CLA says. Copyright of your work
stays yours. The CLA also lets Lefeuvre IT Systems distribute your
contribution under other terms than the AGPL: the Enterprise editions are
built on this core under a commercial license, and they could not include
a contribution without it.

## Making a change

- Read [the engineering rules](docs/ENGINEERING-RULES.md) and the docs of the area you touch; update
  the requirements, tests and docs together.
- Go: `gofmt`, `go vet` and `golangci-lint` (`.golangci.yml`) clean, and
  `go test ./...` of each module you change (`make test`). Web:
  `npm run lint`, `npm run typecheck` and `npm test` in `web/`.
- New source files start with the SPDX header (ADR-0118):

      // SPDX-License-Identifier: AGPL-3.0-only
      // Copyright (c) 2026 Lefeuvre IT Systems

- Do not add a dependency under the GPL or the AGPL, nor copy code under
  them: see [the third-party license policy](docs/legal/THIRD-PARTY-LICENSES.md).
- Never commit a secret, a private key or a real credential, even a test
  one that works somewhere: CI runs gitleaks.
- One topic per pull request, with a description of what changes and how
  it was tested.

## Trademarks

The name BastionOS and its logo are not licensed with the code:
see [TRADEMARKS.md](TRADEMARKS.md).
