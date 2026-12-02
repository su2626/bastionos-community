# Test strategy

Status: **Accepted (P0)**. Applies to all three repositories.

## 1. Principles

- A capability is `done` only with automated tests that exercise its
  acceptance criteria ([DEFINITION-OF-DONE](DEFINITION-OF-DONE.md)).
- Security properties are tested as negative tests (what must be refused),
  not only happy paths.
- Test results are reported as executed. A test that was not run is reported
  as not run.

## 2. Test levels

| Level | Scope | Tools | Where it runs | Phase |
|---|---|---|---|---|
| Unit | Pure Go packages, React components | `go test -race`, Vitest + Testing Library | Every PR | P0 |
| Static analysis | Lint, vet, SAST | golangci-lint (incl. gosec), ESLint, `tsc --noEmit`, CodeQL (if available on the plan) | Every PR | P0 |
| Dependency & licence | Known CVEs, licence allow-list | `govulncheck`, `npm audit` (high+), Trivy fs, license checker | Every PR + nightly | P0 |
| Secret scanning | No secrets in Git | gitleaks | Every PR | P0 |
| Container | Image CVEs, misconfiguration | Trivy image + config, hadolint. BastionOS images and the third-party images of the Compose stack: fixable CRITICAL fails the build, HIGH is reported. Accepted third-party findings live in `build/security/third-party.trivyignore.yaml`, each with a reason and an expiry of at most 90 days | Every PR, push to main, and weekly (Monday) for newly published CVEs | P0 |
| SBOM | Per image, BastionOS and third-party | Syft (SPDX JSON) | Release, PR artifact | P0 |
| Image updates | Base images, Compose third-party images, Go modules, npm, Actions | Dependabot (weekly); CI checks the OpenBao integration test uses the Compose image | Weekly | P0 |
| Deployment | Compose config, Helm render and schema | `docker compose config`, `helm lint`, `helm template` + kubeconform (strict) | Every PR | P0 |
| Smoke | Services start and answer `/healthz`, `/readyz` | Compose up in CI | Every PR | P0 |
| Integration | Real PostgreSQL, Valkey, NATS, OpenBao, SeaweedFS | `testcontainers-go` or Compose services | Every PR (fast set), nightly (full) | P1 |
| Protocol compatibility | Real clients: OpenSSH `ssh/sftp/scp`, `psql`, `mysql`, DBeaver/JDBC drivers, pgx, go-sql-driver | Containerized clients and targets | Nightly + release | P1–P2 |
| Directory | OpenLDAP and Samba AD containers; Keycloak for OIDC/SAML | Integration suite | Nightly | P1–P2 |
| E2E UI | Login, MFA, asset access, replay | Playwright | Nightly + release | P1 |
| Fuzzing | Protocol parsers, policy evaluator, license parser | Go native fuzzing | Nightly (time-boxed) | P1 |
| Property-based | Authorization (deny wins, no widening), license grace | `testing/quick` or `rapid` | Every PR | P1 |
| Security regression | Cross-org access, IDOR, injection, redaction canaries | Dedicated suites | Every PR | P1 |
| Command-policy bypass | Known bypass corpus (aliases, quoting, encodings, escape sequences) | Table tests + real shell targets | Every PR / nightly | P2 |
| Resilience / HA | Kill gateway replica, control-plane replica, PG primary, OpenBao leader, NATS node, sink outage | kind cluster + chaos scripts | Nightly (P2), release gate (P3) | P2 |
| Performance | Concurrent SSH sessions, DB proxy throughput, API latency ([baseline](PERFORMANCE-BASELINE.md), `scripts/perf-baseline.sh`) | Custom Go load client | Release | P3 |
| Backup / restore | PostgreSQL PITR, OpenBao snapshot, S3 | Scripted restore into fresh env | Weekly + release | P2 |
| Licence boundary | Core works with no / expired / invalid / revoked license, license server unreachable | Integration suite | Every PR touching licensing | P1 |
| Pentest | External review | Third party | Before GA | P5 |

## 3. Coverage expectations

- Go: ≥ 80 % statement coverage on `authz`, `license`, `audit`, `secrets`
  and gateway policy packages; coverage is a signal, not the goal.
- Every acceptance criterion of a specification maps to at least one named
  test; the mapping lives in the feature's spec under "Acceptance".

## 4. Test data and secrets

- Test credentials are generated at runtime; none committed.
- OpenBao in tests runs in dev mode with a random root token, never reused.
- Canary secrets (`BASTION-CANARY-<uuid>`) are injected in redaction tests;
  any appearance in logs, exports or events fails the test.

## 5. CI gates

| Gate | Blocking on PR |
|---|---|
| Lint, unit tests, type check | yes |
| gitleaks | yes |
| govulncheck / npm audit (high and critical; npm advisories accepted only through dated entries in `web/audit-exceptions.json`, checked by `scripts/npm-audit.mjs`) | yes |
| Trivy image (critical with fix available) | yes |
| Helm lint + kubeconform, Compose config | yes |
| Compose smoke test | yes |
| Integration (fast set) | yes (from P1) |
| Nightly suites | no (alerts, issues created) |

Changes that touch only documentation (`docs/**`, `*.md`) skip the
`ci` workflow; the secret scan (`secrets` workflow) runs on every change.
Each job has a time limit, so a stuck job cannot hold a runner.
