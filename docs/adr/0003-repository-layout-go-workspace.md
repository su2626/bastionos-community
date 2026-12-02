# ADR-0003: Monorepo layout and Go workspace

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
The main repository hosts the control plane, several gateways, shared
libraries, the web UI and deployment assets. The charter asks for a Go
workspace.

## Decision
- A `go.work` at the root lists one Go module per deployable
  (`services/controlplane`, `services/ssh-gateway`, `services/db-gateway`) and
  one per shared library (`libs/go/platform`, later `libs/go/gateway`,
  `libs/go/license`).
- Module path prefix: `github.com/su2626/bastionos/...`.
- Shared libraries are versioned with the repository (no separate tags) while
  they are internal. Libraries that premium modules or the control center
  consume (license verifier, event schemas, API client) get semver tags
  `libs/go/<name>/vX.Y.Z` once stable.
- Dockerfiles build with `GOWORK` enabled from the repository root so the
  workspace replaces apply; `GOFLAGS=-trimpath`, `CGO_ENABLED=0`, pinned Go
  toolchain in `go.work` (`go 1.27.4` at P0; Go 1.24 was dropped because its
  standard library no longer receives security fixes).
- Web UI in `web/` with its own `package.json` and lockfile.

## Alternatives considered
- Single Go module: simpler, but every service pulls every dependency
  (protocol libraries), enlarging SBOMs and vulnerability scope per image.
- Separate repositories per service: cross-cutting changes need many PRs.

## Consequences
Per-image dependency sets and SBOMs. CI must run `go` commands per module
(scripted in the `Makefile`).
