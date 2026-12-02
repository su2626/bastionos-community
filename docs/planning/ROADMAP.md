# Development roadmap

Status: **Accepted**. Phases are ordered by dependency and risk, not by
calendar. Durations are rough estimates for a small senior team (3–5
engineers) and must be re-estimated at each phase gate. A phase ends only when
its exit criteria are met and verified.

```mermaid
flowchart LR
  P0[P0 Inception & socle] --> P1[P1 Core MVP: IAM, inventory, SSH, audit]
  P1 --> P2[P2 DB proxy, policies, sharing, export, HA]
  P2 --> P3[P3 Graphical, K8s, more DBs, air-gap]
  P3 --> P4[P4 Premium modules v1]
  P4 --> P5[P5 GA hardening & extended parity]
```

## P0 — Inception and technical foundation (≈ 2–3 weeks)

Goal: shared understanding, decisions, and a buildable, testable,
deployable skeleton.

Deliverables: gap analysis, architecture, ADRs, parity matrix, threat model,
test strategy, DoD, backlog, roadmap; Go workspace; control plane, SSH and DB
gateway skeletons with health/readiness; React shell; Dockerfiles; Compose;
Helm; CI with lint/test/scan/SBOM; premium and control-center skeletons;
license format spec.

Exit criteria:
- ADRs reviewed by the product owner (accepted or amended).
- CI green on `main` of all three repositories.
- `docker compose up` brings every service to healthy; Helm chart renders and
  validates against Kubernetes schemas.
- gitleaks clean; no privileged container; STATUS.md reflects reality.

## P1 — Core MVP (≈ 3–4 months)

Goal: an organization can manage users, assets and accounts, and users can
open audited SSH sessions with credentials injected from OpenBao.

Scope: EP-PLAT (config, migrations, observability), EP-IAM (local auth, TOTP,
LDAP/AD sync, OIDC), EP-AUTHZ (RBAC, access policies with time windows),
EP-INV, EP-SEC (OpenBao KV, wrapping, Transit for recordings), EP-SSH (native
SSH, web terminal, SFTP, recording/replay, termination), EP-AUD (events,
outbox, UI search), EP-LIC (verifier library, license import).

Exit criteria: acceptance criteria of the corresponding specs pass with real
clients; cross-org and license-boundary suites pass; internal alpha.

## P2 — Native database access, command control, sharing, export, HA (≈ 3 months)

Scope: PostgreSQL and MySQL/MariaDB native proxy; command policies
exact/contains/regex with simulation; ad hoc commands (one command sent to
several assets at once, each one's output shown, under the same access
policies, command control and audit); session sharing and live monitoring;
SCP and jump hosts; remote gateways placed at a customer's site that only
dial out to the central BastionOS (no inbound port or VPN at that site) to
reach its assets; an Internet-facing access point for external users that is only a relay:
it holds no accounts, rights or secrets of its own; external users' accounts
and rights stay on the central BastionOS (marked external), which dials out
to the relay, so nothing opens a port towards the central one. Security
requirements agreed with the product owner: a fully compromised relay must
not yield credentials or session content (the relay decrypts nothing, web
and SSH stay encrypted end to end to the central BastionOS), only external
accounts are accepted through it (never an administrator), its link can be
cut by the targeted freeze of panic mode, recordings stay central, the
relay has no administration interface and its state is shown in the
central console. As an exposed component, it gets a threat model update
and an ADR before any code; audit export to Loki, Elasticsearch, OpenSearch, Syslog;
tamper-evident chain; panic mode (targeted and full freeze, lifted by a
quorum of key holders, [ADR-0027](../adr/0027-panic-mode.md)); SAML and WebAuthn; HA tests on kind; backup/restore
automation.

Exit criteria: failure tests documented with measured behaviour; export
no-silent-loss test passes; private beta.

## P3 — Protocol breadth and air-gapped installs (≈ 3–4 months)

Scope: RDP/VNC via guacd; Kubernetes gateway; Redis/Valkey, MongoDB, SQL
Server proxies; Telnet; web DB workbench; air-gapped bundle; manual
rotation; watermarking; performance baseline.

## P4 — Premium modules v1 (≈ 3 months, partly parallel with P3)

Scope: Access Workflow (requests, approvals, command confirm), Secrets
Autopilot (scheduled rotation, push), Infrastructure Discovery (cloud,
VMware/Proxmox, NetBox), Compliance Center (evidence packs, recertification),
Operations & HA (drills, diagnostics). Control Center production readiness
(signing ceremony, Stripe, portal MVP).

## P5 — GA hardening and extended parity

Scope: external penetration test, Security Intelligence, Oracle feasibility
outcome, remote apps decision, documentation completeness, support
processes, certification evidence.

Carried over from P4 (found at its gate): penetration test by the team
before the external one (product owner, 2026-11-20; done 2026-11-22,
[PENTEST-2026-11](../security/PENTEST-2026-11.md)); Compose overlays for
Secrets Autopilot, Infrastructure Discovery, Compliance Center and
Operations & HA (only Access Workflow has one), and Helm packaging of every
module; account push and key rotation (Secrets Autopilot rotates SSH
passwords only); network scan and account discovery; retention of
recordings; RDP certificate verification; recording of Kubernetes exec
streams; trials on real targets (risk R-14); Control Center go-live
(production root key, Stripe live mode), both decisions of the product
owner.

## Phase gate checklist

At each gate: STATUS.md and parity matrix updated; threat model reviewed;
ADR statuses updated; risks re-assessed; roadmap re-estimated.

## Gate records

### P4 gate (2026-11-21)

- **Scope delivered in code**: the five modules of v1 as services with
  their own databases (premium ADR-0002 to ADR-0007), their core side and
  console pages (ADR-0075, ADR-0077 to ADR-0080), command review in
  Community (ADR-0076), the Control Center's issuance, test-mode billing,
  portal and merchant dashboard (CC ADR-0003 to ADR-0007), the development
  license (ADR-0081). Infrastructure Discovery reads NetBox, Proxmox VE,
  vCenter, AWS EC2, Azure and Google Compute Engine.
- **Checklist**: [STATUS](../STATUS.md) reviewed (stale P0 rows corrected,
  directory sync row added); [parity matrix](../product/JUMPSERVER-PARITY.md)
  brought up to date; [threat model](../security/THREAT-MODEL.md) reviewed
  (TB12 to TB15, T41 to T57); every ADR of the three repositories accepted,
  premium ADR-0001 amended to what was built; risks re-assessed and R-14 to
  R-17 added ([GAP-ANALYSIS](../analysis/GAP-ANALYSIS.md#re-assessment-at-the-p4-gate-2026-11-21)).
- **Not met**: Control Center production readiness. The signing ceremony
  and Stripe live mode wait for the product owner; until then every
  installation is Community.
- **Re-estimate**: the durations above assumed a team of three to five.
  Observed pace: P0 to P4 in five days of continuous work. The P5 code
  (Security Intelligence, the items carried over) is estimated at one to two
  weeks at that pace; the external penetration test, certification evidence
  and support processes depend on third parties and take months, not days.
