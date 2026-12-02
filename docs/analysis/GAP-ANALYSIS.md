# Inception gap analysis (2026-11-17)

Review of every Markdown file in the three repositories (revision of
2026-11-17 including the IAM/SSO/AD-sync, seat-pack, pricing, billing and
customer-portal specifications) against the project charter. Each item lists the finding, its impact and the proposed resolution.
Resolutions marked **ADR** are recorded as ADRs, accepted on 2026-11-17
(acceptance delegated by the product owner).

## 1. Inconsistencies

| # | Finding | Impact | Proposed resolution |
|---|---|---|---|
| I-1 | The charter lists "temporary JIT access" as a core auth feature, while `bastionos-premium` sells "Access Workflow and JIT". The DB gateway spec mentions "optional JIT approval". | Unclear edition boundary; risk of paywalling a security control. | Time-bound grants (start/end, self-expiring) are **Community**. Request/approval workflows, multi-stage approvals and ITSM integrations are **Premium**. [ADR-0012](../adr/0012-premium-boundary.md) |
| I-2 | `DEPLOYMENT-AND-HA.md` lists a "local license verifier" as a separate OCI image; the charter calls it a "local verifier" inside the main product. | An extra network service enlarges the attack surface and adds a failure mode. | Ship the verifier as a Go library embedded in the control plane; no separate image. [ADR-0013](../adr/0013-licensing.md) |
| I-3 | The premium README lists Loki/Elasticsearch/OpenSearch as Community exports but omits Syslog; the core README includes Syslog. | Ambiguous edition of Syslog export. | Syslog (RFC 5424 over TLS) is Community, as stated in the core spec. Fix the premium README. |
| I-4 | The charter names "Redis" and "MinIO" as reference components. Redis ≥ 7.4 is no longer BSD-licensed; MinIO is AGPLv3, in maintenance mode and no longer publishes official community images. | Supply and licensing risk for a proprietary product shipping these in its bundles. | Valkey (BSD-3) for the cache ([ADR-0009](../adr/0009-cache-valkey.md)); S3 API as the only contract, MinIO not mandated, SeaweedFS (Apache-2.0) for development ([ADR-0010](../adr/0010-object-storage.md)). |
| I-5 | The charter mentions "users and organizations" and "tenant isolation" with no tenancy model. | Every table, API and event depends on this choice. | Logical organizations within one installation; `org_id` on every tenant-scoped row, enforced in the service layer and by PostgreSQL row-level security. Not a shared multi-customer SaaS. [ADR-0004](../adr/0004-tenancy-model.md) |
| I-6 | Premium "interacts with core only through stable versioned interfaces", but no interface mechanism exists. | Without a defined boundary, premium code will leak into core. | Premium modules are separate services and images that use the public versioned REST API, internal gRPC contracts and NATS subjects. No Go plugins and no build-tag merging. [ADR-0012](../adr/0012-premium-boundary.md) |
| I-7 | The charter asks for "user and asset quotas" in licenses; the updated specs state **unlimited assets in all editions** and seat packs for privileged human users only. | License claims and verifier logic. | The updated specs win: no asset quota claim in the license format; assets reported as informational counts only. Charter wording to be updated. |
| I-8 | `PRICING-AND-ENTITLEMENTS.md` (control center) still says "Assets/user limits must have transparent counting semantics", which contradicts "no asset limit". | Ambiguity for implementers. | Reword to "user seat limits and informational asset counts". |
| I-9 | `BILLING-ARCHITECTURE.md` says Stripe is "decision pending vendor onboarding" in one section and a firm "Decision" in another. | Low. | Record Stripe-first as an ADR in the control-center repo with the pending legal/tax review as an explicit precondition. |
| I-10 | Seat overage behaviour is not defined: Pro includes 10 privileged users, but Community has unlimited users for core features. What exactly stops (or does not) for the 11th user of a Pro instance? | Directly drives verifier and premium module behaviour. | **Decided 2026-11-17 by the product owner: 7-day grace period, then limitation of premium modules; Community core is never affected.** See [ADR-0013](../adr/0013-licensing.md). |

## 2. Missing decisions and specifications

| # | Missing | Where it is addressed |
|---|---|---|
| M-1 | IAM: OIDC, SAML, LDAP/AD sync and SCIM are now specified ([IAM-SSO-AD-SYNC](../features/IAM-SSO-AD-SYNC.md)). Still missing: user/organization lifecycle, local password policy, MFA (TOTP/WebAuthn) enrolment and recovery, session/token lifetimes, API tokens | Backlog EP-IAM; spec in P1 |
| M-2 | Authorization model (RBAC + ABAC, scopes, time and network conditions) | [ADR-0006](../adr/0006-authorization-model.md) |
| M-3 | Asset, account, platform and zone data model | Backlog EP-INV |
| M-4 | How gateways obtain authorization and credentials without trusting the client | [ADR-0005](../adr/0005-gateway-authorization.md), [ADR-0007](../adr/0007-openbao.md) |
| M-5 | API style, versioning and error model; event envelope | [API-AND-EVENTS](../architecture/API-AND-EVENTS.md) |
| M-6 | OpenBao topology, auth methods, policies and outage behaviour | [ADR-0007](../adr/0007-openbao.md), [ARCHITECTURE §5](../architecture/ARCHITECTURE.md#5-openbao-architecture) |
| M-7 | Recording encryption scheme and storage | [ADR-0010](../adr/0010-object-storage.md), [ADR-0011](../adr/0011-audit-pipeline.md) |
| M-8 | RDP/VNC, Kubernetes and web application access | [ADR-0014](../adr/0014-graphical-protocols.md), parity matrix |
| M-9 | License file format, trust registry, grace period, usage counting definitions | [ADR-0013](../adr/0013-licensing.md), `bastionos-control-center/docs/LICENSE-FORMAT.md` |
| M-10 | Threat model, test strategy, Definition of Done | [THREAT-MODEL](../security/THREAT-MODEL.md), [TEST-STRATEGY](../quality/TEST-STRATEGY.md), [DoD](../quality/DEFINITION-OF-DONE.md) |
| M-11 | Retention and consent policy for terminal recordings (GDPR) | Backlog EP-AUD-07, legal review |
| M-12 | Supported platform matrix (Kubernetes versions, OS, architectures) | [ROADMAP](../planning/ROADMAP.md) P1 entry criterion |
| M-14 | Exact rule for "authorization freshness" when directory sync is stale (threshold, what is blocked, emergency access) | Backlog EP-IAM-08 |
| M-15 | How a seat count is computed locally (which permissions make a user "entitled to open a privileged session") and how it is reported offline | [ADR-0013](../adr/0013-licensing.md), backlog EP-LIC |
| M-13 | End-user license agreement and third-party notices | [THIRD-PARTY-LICENSES](../legal/THIRD-PARTY-LICENSES.md); legal review required |

## 3. Technical risks

| # | Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| R-1 | Full JumpServer parity is a multi-year scope. | High | High | Strict phasing ([ROADMAP](../planning/ROADMAP.md)); parity tracked per feature, never claimed in bulk. |
| R-2 | Command filtering is bypassable (aliases, encodings, scripts, interactive tools). | Certain | Medium | Documented limitation; host-side least privilege; parse-aware controls where practical; bypass test suites. |
| R-3 | Native DB protocols (TDS for SQL Server, TNS for Oracle) are complex, partially documented and sometimes license-encumbered. | High | Medium | PostgreSQL and MySQL first; Oracle only after a feasibility and licensing study. |
| R-4 | OpenBao unavailable means no new credentials. | Medium | High | New sessions fail closed with a clear error; established sessions continue; OpenBao HA with Raft; runbooks. |
| R-5 | Audit sink outage could lose security events. | Medium | High | Transactional outbox, JetStream durable streams, bounded local buffer, explicit loss alerts, configurable degraded mode (block new sessions when audit cannot persist). |
| R-6 | Active TCP sessions cannot migrate across gateway failure. | Certain | Medium | Documented; drain on rolling updates; client reconnection; no false claims. |
| R-7 | Graphical protocols (RDP/VNC) need a mature implementation. | High | Medium | Wrap Apache Guacamole `guacd` (Apache-2.0) behind our own gateway rather than writing an RDP stack. |
| R-8 | License enforcement is client-side and therefore patchable. | Certain | Low | No claim of unpatchable DRM; contractual terms; signed usage snapshots; server-side anomaly detection on activations. |
| R-9 | Contamination with GPL code from JumpServer. | Low | High | Parity matrix based on public documentation only; no source review; dependency licence scanning in CI. |
| R-10 | Session recordings contain personal and secret data. | Certain | High | Encryption at rest with envelope keys from OpenBao Transit; RBAC on replay; retention policies; legal review of consent. |
| R-11 | Offline root key ceremony is not organized. | Medium | High | Procedure documented in the control-center repo before the first production license is issued. |
| R-12 | Directory sync with nested AD groups at scale (paging, range retrieval, large groups) is a frequent source of PAM incidents. | Medium | High | Dry-run preview, least-privilege conflict resolution, integration tests against Samba AD and OpenLDAP containers. |
| R-13 | Billing state errors (out-of-order webhooks) could mint or remove entitlements wrongly. | Medium | Medium | Durable inbox, idempotent processing, re-fetch authoritative state, reconciliation job (as specified in the control-center repo). |
| R-14 | Features tested only against containers, never against the real thing: RDP on a Windows host, Telnet on network equipment, Active Directory (OpenLDAP only in CI), OpenBao Kubernetes auth on a real cluster, the full freeze on a real stack. | Medium | Medium | Listed in [STATUS](../STATUS.md); trials on the product owner's machines in P5 before any claim. |
| R-15 | No penetration test yet. | Certain | High | Internal test in P5 by the team that knows the code, then an external test before general availability and certifications. |
| R-16 | Each premium module is a service with its own database: five more services to run, back up and upgrade. | Medium | Medium | One image recipe for every module; one Compose overlay for the five (`compose.premium.yaml`) and one Helm values section (`premiumModules`), each off by default; health in the Operations & HA module. |
| R-17 | Cloud and hypervisor APIs change (EC2 Query 2016-11-15, Azure Resource Manager 2024-07-01, Compute v1, vCenter, Proxmox, NetBox). | Low | Medium | API versions pinned; tests with recorded answers; a failing source reports its error and changes nothing. |

### Re-assessment at the P4 gate (2026-11-21)

| # | Now | Why |
|---|---|---|
| R-1 | High, unchanged | P0 to P4 are done in code; parity is tracked row by row in the [matrix](../product/JUMPSERVER-PARITY.md), updated at this gate. |
| R-2 | Unchanged | The `review` action (one reviewer, ADR-0076) adds a human check, not a sandbox. |
| R-3 | Lower for SQL Server, unchanged for Oracle | TDS 7.2 to 8.0 proxied and tested against SQL Server 2022 in CI (ADR-0065); Oracle stays a P5 study. |
| R-4 | Mitigated | New sessions fail closed, replicas start degraded after 15 s, drilled on Compose and kind. |
| R-5 | Mitigated | Outbox, JetStream, loss alerts; the no-silent-loss test was the P2 exit criterion. |
| R-6 | Unchanged, documented | |
| R-7 | Mitigated, not proven | guacd beside the gateway (ADR-0067); RDP not tried on a real Windows host; certificates trusted on first use then required (ADR-0083, threat T41). |
| R-8 | Unchanged | |
| R-9 | Unchanged | Matrix rebuilt from STATUS and public documentation only. |
| R-10 | Mitigated | Envelope encryption and replay permission done; retention of recordings by `controlplane recordings purge` (ADR-0082), off by default: the duration is the administrator's choice; legal review of consent remains the customer's. |
| R-11 | Open, high | The ceremony tool exists (`cc-ceremony`, outside the image) but the production root key is not made: every installation is Community until then. The product owner makes it offline. |
| R-12 | Partly mitigated | Guards against mass disabling, ranged `member` values, nested groups; tested against OpenLDAP only (R-14). |
| R-13 | Mitigated in test mode | Verified, idempotent webhooks, state fetched again, reconciliation that never revokes; Stripe live mode not opened. |

## 4. What the existing specifications get right

The existing specifications already set sound guardrails that this analysis
keeps: no fail-open authorization in gateways, no claim of absolute command
blocking, explicit non-migration of active sessions, separation of recordings
from operational logs, at-least-once audit delivery with deduplication, and
"license outage never disables core PAM".
