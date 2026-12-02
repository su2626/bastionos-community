# Prioritized backlog

Status: **Accepted**. Priority: `P0` (this phase) to `P5`. Each item becomes a
GitHub issue when started; acceptance criteria are refined in the
feature specification before implementation
([DoD](../quality/DEFINITION-OF-DONE.md)).

Edition: `C` Community, `P:<module>` Premium.

## P0 — Inception and socle

| ID | Item | Ed. | Acceptance (summary) | Repo |
|---|---|---|---|---|
| P0-01 | Gap analysis, architecture, ADRs, parity, threat model, tests, DoD, backlog, roadmap | C | Documents merged; ADRs reviewed by product owner | core |
| P0-02 | Go workspace with `controlplane`, `ssh-gateway`, `db-gateway`, `libs/go/platform` | C | `go build ./...` and `go test -race ./...` pass for every module | core |
| P0-03 | Shared platform library: config from env, structured JSON logging (slog), HTTP server with `/healthz` `/readyz` `/version`, graceful shutdown with drain | C | Unit tests: readiness fails during drain and when a check fails; no secret in health output | core |
| P0-04 | React + TypeScript shell (Vite), status page calling `/api/v1/system/health` placeholder | C | `npm run lint`, `typecheck`, `test`, `build` pass | core |
| P0-05 | Multi-stage Dockerfiles, distroless non-root, read-only | C | Images build; `docker inspect` shows non-root user | core |
| P0-06 | Docker Compose dev: services + PostgreSQL, Valkey, NATS JetStream, OpenBao (dev), SeaweedFS | C | `docker compose up` → all healthchecks healthy | core |
| P0-07 | Helm chart: deployments, services (L4 for gateways), PDB, security contexts, values schema | C | `helm lint` + kubeconform strict pass; Pod Security restricted compatible | core |
| P0-08 | CI: lint, tests, build, gitleaks, govulncheck, Trivy, SBOM, Helm/Compose validation, Compose smoke | C | Workflows green on the PR | core |
| P0-09 | Premium repository skeleton: module layout, Go module, CI, ADR on integration | P | CI green | premium |
| P0-10 | Control-center skeleton: service with health, Go module, CI, license format spec and test vectors | — | CI green; spec reviewed | control-center |

## P1 — Core MVP

| ID | Item | Ed. | Depends on |
|---|---|---|---|
| EP-PLAT-01 | Database migrations framework, PostgreSQL schema v1 with org_id + RLS | C | P0 |
| EP-PLAT-02 | OpenTelemetry tracing and Prometheus metrics | C | P0 |
| EP-PLAT-03 | OpenAPI contract, generated server interfaces and TS client | C | P0 |
| EP-PLAT-04 | Internal mTLS between gateways and control plane | C | EP-SEC-01 |
| EP-IAM-01 | Users, groups, organizations, memberships | C | EP-PLAT-01 |
| EP-IAM-02 | Local authentication, password policy, lockout, break-glass account | C | EP-IAM-01 |
| EP-IAM-03 | TOTP MFA, enforced for administrators | C | EP-IAM-02 |
| EP-IAM-04 | LDAP/LDAPS & AD sync: config, test, dry-run, paging, nested groups, disable | C | EP-IAM-01, EP-SEC-01 |
| EP-IAM-05 | OIDC (Auth Code + PKCE), Keycloak/Entra/Okta tests | C | EP-IAM-01 |
| EP-IAM-06 | Group mapping provider → BastionOS groups → policies | C | EP-IAM-04/05, EP-AUTHZ-02 |
| EP-IAM-07 | API tokens (scoped, expiring) | C | EP-IAM-01 |
| EP-IAM-08 | Directory freshness policy and stale-sync handling | C | EP-IAM-04 |
| EP-AUTHZ-01 | Admin RBAC | C | EP-IAM-01 |
| EP-AUTHZ-02 | Access policies with validity windows, schedules, CIDR, deny precedence, simulation | C | EP-INV-01 |
| EP-INV-01 | Assets, nodes, platforms, accounts (secret references) | C | EP-PLAT-01 |
| EP-INV-02 | CSV import/export | C | EP-INV-01 |
| EP-SEC-01 | OpenBao client, auth (AppRole/K8s), policies in repo + CI tests | C | P0 |
| EP-SEC-02 | Account secrets in KV v2, write-only API, checkout audit | C | EP-SEC-01, EP-INV-01 |
| EP-SEC-03 | Response-wrapped credential delivery to gateways | C | EP-SEC-01 |
| EP-SEC-04 | Customer-managed OpenBao (ADR-0018): policy bundle parameterized by mounts/namespace, `openbao check` preflight via `sys/capabilities-self`, integration tests against a non-dev OpenBao with private CA, namespace and custom mounts | C | EP-SEC-01 |
| EP-SSH-01 | SSH gateway: user auth via CP, decision, target connection with injected credential | C | EP-AUTHZ-02, EP-SEC-03 |
| EP-SSH-02 | Web terminal (xterm.js over WSS, connection tickets); colour themes chosen by each user from a list (as in PuTTY), preference stored per user | C | EP-SSH-01 |
| EP-SSH-03 | SFTP with transfer audit and upload/download permissions | C | EP-SSH-01 |
| EP-SSH-04 | Recording (asciicast-compatible format, encrypted, S3) and replay UI | C | EP-SSH-01 |
| EP-SSH-05 | Admin termination of sessions | C | EP-SSH-01 |
| EP-SSH-06 | Command records (observable commands) | C | EP-SSH-01 |
| EP-AUD-01 | Event envelope, JSON Schemas, outbox, JetStream relay | C | EP-PLAT-01 |
| EP-AUD-02 | Audit search UI (logins, sessions, commands, transfers, admin changes) | C | EP-AUD-01 |
| EP-LIC-01 | License verifier library + test vectors shared with control center | C | P0-10 |
| EP-LIC-02 | License import UI/API, entitlements service, local seat counting | C | EP-LIC-01, EP-AUTHZ-02 |
| EP-UI-01 | UI foundation: auth flow, layout, component library decision; colours only through theme tokens, several themes chosen by each user (amber on black is one of them), preference stored per user | C | EP-IAM-02 |

## P2 — DB proxy, command control, sharing, export, HA

| ID | Item | Ed. |
|---|---|---|
| EP-DB-01 | PostgreSQL native proxy (TLS, SCRAM to target, extended protocol, COPY, cancel) | C |
| EP-DB-02 | MySQL/MariaDB native proxy | C |
| EP-DB-03 | Query metadata audit with fingerprinting and redaction policies | C |
| EP-CMD-01 | Command policies exact/contains/regex, actions permit/deny/alert/approval (single approver), priorities, scopes, simulation, bypass suite | C |
| EP-SSH-07 | Session sharing with invitations, observer/control, revocation | C |
| EP-SSH-08 | Live monitoring with reason and audit | C |
| EP-SSH-09 | SCP and jump hosts / zones | C |
| EP-AUD-03 | Exporters: Loki, Elasticsearch, OpenSearch, Syslog TLS, OTLP; health UI | C |
| EP-AUD-04 | Hash chain and Transit-signed checkpoints, verification CLI | C |
| EP-AUD-05 | Retention policies; recording consent notices | C |
| EP-IAM-09 | SAML 2.0 SP | C |
| EP-IAM-10 | WebAuthn / passkeys | C |
| EP-HA-01 | HA test suite on kind (gateway, CP, PG, OpenBao, NATS failures) | C |
| EP-HA-02 | Backup/restore automation and restore tests (Compose scripts and drill done, ADR-0055) | C |

## P3 — P5 (epics)

| ID | Epic | Ed. | Phase |
|---|---|---|---|
| EP-GFX | RDP/VNC via guacd, recording | C | P3 |
| EP-K8S | Kubernetes gateway | C | P3 |
| EP-DB-04 | Redis/Valkey, MongoDB, SQL Server proxies | C | P3 |
| EP-WEBDB | Browser DB workbench | C | P3 |
| EP-AIRGAP | Offline bundles, image mirroring, offline license/trust updates (bundle and registry push done, ADR-0066) | C | P3 |
| EP-ROT-01 | Manual one-off password/key rotation | C | P3 |
| EP-SCIM | SCIM 2.0 provisioning | C | P3 |
| PR-AW | Access Workflow: self-service requests, multi-stage approval chains (access and commands), ITSM/ChatOps | P:Access Workflow | P4 |
| PR-SA | Secrets Autopilot: scheduled rotation, push, rollback, evidence | P:Secrets Autopilot | P4 |
| PR-ID | Infrastructure Discovery: cloud, VMware/Proxmox, NetBox | P:Infrastructure Discovery | P4 |
| PR-CC | Compliance Center: evidence packs, recertification | P:Compliance Center | P4 |
| PR-OPS | Operations & HA: drills, multi-site diagnostics | P:Operations & HA | P4 |
| PR-SI | Security Intelligence: anomalies, correlation | P:Security Intelligence | P5 |
| EP-DB-05 | Oracle feasibility and licensing study | C | P5 |
| CC-* | Control Center: signer, trust registry, Stripe, portal (see control-center backlog) | — | P1–P4 |

## Open product decisions (blocking later items, not P0)

| ID | Decision | Needed before |
|---|---|---|
| D-1 | Seat overage: 7-day grace, then premium modules limited; core never affected (decided 2026-11-17, GAP I-10) | EP-LIC-02 |
| D-2 | Job center (remote command execution / playbooks): include or not, edition | P5 |
| D-3 | Remote apps and theming edition | P5 |
| D-4 | Recording consent and default retention per region | EP-AUD-05 |
