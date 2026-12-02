# ADR-0016: Container, Compose and Helm baseline

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Decision
- Multi-stage Dockerfiles; Go services run on
  `gcr.io/distroless/static-debian12:nonroot` (UID 65532), static binaries,
  `-trimpath`, version info via `-ldflags`.
- Runtime defaults: non-root, read-only root filesystem, all Linux
  capabilities dropped, `no-new-privileges`, seccomp `RuntimeDefault`, no
  privileged containers, no host networking, no host paths.
- Ports above 1024 inside containers (SSH 2222, PostgreSQL proxy 15432,
  MySQL proxy 13306, HTTP 8080, metrics 9090); the load balancer maps public
  ports.
- Every service exposes `/healthz` (liveness: process is alive),
  `/readyz` (readiness: dependencies reachable and not draining) and
  `/version`; `SIGTERM` triggers readiness failure, drain, then shutdown.
- Configuration: environment variables with a `BASTION_` prefix, identical
  names in Compose and Helm; secrets only through files (`*_FILE`) mounted
  from OpenBao Agent, Kubernetes Secrets synced by an operator, or Compose
  secrets — never inline values.
- Images: versioned tags (semver) plus digest; signed with cosign (keyless in
  CI, key-based for air-gapped verification) and shipped with an SPDX SBOM.
- Helm: one chart `bastionos`, values schema (`values.schema.json`),
  PodDisruptionBudgets, anti-affinity, separate L4 Services for gateways.

## Consequences
Distroless images have no shell: debugging uses ephemeral debug containers.
