# JumpServer functional parity matrix

Status: **planning document**. Built from JumpServer's **public product
documentation and feature descriptions only**. No JumpServer source code was
read or reused (JumpServer is GPL-3.0; see
[THIRD-PARTY-LICENSES](../legal/THIRD-PARTY-LICENSES.md)). Feature names
describe capabilities, not JumpServer's implementation. Re-verify against the
current JumpServer release before claiming parity publicly.

Columns:
- **JS**: availability in JumpServer — `CE` community, `EE` enterprise only
  (as publicly documented; to verify).
- **Edition**: target BastionOS edition — `Community` or `Premium (<module>)`.
- **Phase**: target phase from the [ROADMAP](../planning/ROADMAP.md).
- **Status**: BastionOS implementation status, reviewed against
  [STATUS](../STATUS.md) at the P4 phase gate (2026-11-21); STATUS is the
  source of truth when they differ.

## 1. Identity and access

| Capability | JS | BastionOS edition | Phase | Status | Notes |
|---|---|---|---|---|---|
| Local users, user groups | CE | Community | P1 | done | |
| Organizations (multi-org) | EE | Community | P1 | done | [ADR-0004](../adr/0004-tenancy-model.md); differentiator |
| Admin RBAC (system/org roles, custom roles) | CE | Community | P1 | done | Built-in roles and roles made of chosen permissions, per organization ([ADR-0020](../adr/0020-administrative-rbac.md)) |
| MFA TOTP | CE | Community | P1 | done | |
| MFA WebAuthn / passkeys | CE | Community | P2 | done | |
| MFA SMS / RADIUS | CE | Enterprise Basic (RADIUS) | P3 | done (RADIUS) | RADIUS for OTP appliances ([ADR-0102](../adr/0102-radius-second-factor.md)); no SMS second factor (weak, [ADR-0101](../adr/0101-sms-alerts.md)). SMS **alerts** to on-call staff: Enterprise Standard, ADR-0101 |
| LDAP / AD authentication and sync | CE | Community | P1 | done | [IAM-SSO-AD-SYNC](../features/IAM-SSO-AD-SYNC.md) |
| OIDC | CE | Community | P1 | done | |
| SAML 2.0 | CE | Community | P2 | done | |
| CAS, OAuth2 generic | CE | Community | P3 | not started | OIDC covers most needs |
| SCIM provisioning | — | Enterprise Basic | P3 | done | ADR-0103; Entra ID and Okta |
| Regional SSO (WeCom, DingTalk, Feishu, Lark) | CE | — | not planned | — | Not relevant for the target market; via OIDC if needed |
| Login ACL (IP, time, confirm) | CE | Community | P2 | done | Source networks and weekly schedules of access policies; sign-in rules (networks, hours, client; allow, deny, confirmation by a reviewer), ADR-0137 |
| Password policy, login lockout | CE | Community | P1 | done | |
| API access keys / tokens | CE | Community | P1 | not started | Connection tokens for database clients only; personal API tokens not done |

## 2. Assets and accounts

| Capability | JS | BastionOS edition | Phase | Status | Notes |
|---|---|---|---|---|---|
| Hosts (Linux/Unix, Windows) | CE | Community | P1 | done | SSH, SFTP, Telnet, RDP and VNC sessions ([INVENTORY](../features/INVENTORY.md)) |
| Network devices | CE | Community | P2 | partial | SSH, and Telnet through the SSH gateway ([ADR-0074](../adr/0074-telnet-through-the-ssh-gateway.md)); platform Network device |
| Databases as assets | CE | Community | P1 | done | PostgreSQL, MySQL/MariaDB, Redis/Valkey, MongoDB and SQL Server through the database gateway |
| Cloud assets (K8s clusters, cloud consoles) | CE | Community | P3 | partial | Kubernetes clusters through the database gateway ([ADR-0072](../adr/0072-kubernetes-gateway.md)); cloud consoles not done |
| Web applications | CE | Community | P4 | done | Web administration interfaces as assets ([ADR-0125](../adr/0125-web-interfaces-as-assets.md)) |
| Asset tree / nodes, labels | CE | Community | P1 | done | Node tree and asset tags |
| Platforms (protocol defaults per OS/type) | CE | Community | P1 | done | Built-in platforms; custom ones later |
| Zones / network domains with jump gateways | CE | Community | P2 | done | Zones and jump hosts for SSH; the database gateway through a zone later |
| Account templates | CE | Community | P2 | done | Reusable accounts ([ADR-0028](../adr/0028-reusable-accounts.md)) |
| Privileged accounts with secrets in vault | CE | Community | P1 | done | Secrets in OpenBao ([ADR-0007](../adr/0007-openbao.md)) |
| Account push to targets | EE | Premium (Secrets Autopilot) | P4 | partial | Through a privileged account of the asset, root or sudo, creating the account on request, passwords and SSH keys on POSIX targets ([ADR-0086](../adr/0086-account-push.md)); from the console and the module API, not yet from schedules; Windows and network devices later |
| Password / key rotation (scheduled) | EE | Premium (Secrets Autopilot) | P4 | partial | Scheduled rotation of SSH passwords (Secrets Autopilot, [ADR-0077](../adr/0077-module-rotations.md)); manual rotation of passwords ([ADR-0070](../adr/0070-manual-password-rotation.md)) and SSH keys ([ADR-0085](../adr/0085-ssh-key-rotation.md)) in Community, and scheduled for both; other account types later |
| Account discovery on targets | EE | Premium (Infrastructure Discovery) | P4 | not started | |
| Account backup / export | EE | Community (encrypted export) | P3 | not started | |
| Account risk checks (weak, leaked, dormant) | EE | Premium (Security Intelligence) | P5 | partial | Stale, missing and dormant secrets, plus anomaly rules on sign-ins and access decisions (core ADR-0087, premium ADR-0008); weak or leaked passwords are not checked: the module never sees a secret |
| Asset discovery (cloud sync, network scan) | EE | Premium (Infrastructure Discovery) | P4 | partial | NetBox, Proxmox VE, vCenter, AWS EC2, Azure and Google Compute Engine ([ADR-0078](../adr/0078-module-asset-imports.md)); network scan later |
| Bulk import / export (CSV) | CE | Community | P1 | not started | |

## 3. Authorization

| Capability | JS | BastionOS edition | Phase | Status | Notes |
|---|---|---|---|---|---|
| Asset permissions (users/groups × assets/nodes × accounts) | CE | Community | P1 | done | |
| Actions: connect, upload, download, copy, paste, share | CE | Community | P1–P2 | done | Connect, upload, download; clipboard of desktops by the same actions; sharing by invitation |
| Validity window on permissions | CE | Community | P1 | done | Time-bound JIT basic |
| Command filter ACL (deny, allow, confirm, alert) | CE | Community | P2 | done | Confirmation by one reviewer in Community ([ADR-0076](../adr/0076-command-review.md)), SSH only; multi-stage chains and ITSM in Premium Access Workflow |
| Connect-method ACL | CE | Community | P2 | done | Protocols of access policies |
| Login asset ACL / login confirm | CE | Community (rules), Premium (approval flow) | P2/P4 | done | Rules in access policies; access requests approved in Access Workflow; a confirmation at each sign-in by sign-in rules (ADR-0137) and at each connection to an asset by access policies (ADR-0138) |
| Ticket workflows (asset request, login confirm, command confirm) | EE | Premium (Access Workflow) | P4 | partial | Access requests with multi-stage approval chains (Access Workflow); command confirmation in Community; login confirm and ITSM later |

## 4. Protocols and access methods

| Capability | JS | BastionOS edition | Phase | Status | Notes |
|---|---|---|---|---|---|
| Web terminal SSH | CE | Community | P1 | done | xterm.js; per-user colour themes picked from a list, as in PuTTY (product owner, 2026-11-17) |
| Native SSH client through gateway | CE | Community | P1 | done | By password or by the user's own SSH key, straight to a target or through a terminal menu of the user's machines ([ADR-0161](../adr/0161-ssh-keys-and-terminal-menu.md)) |
| SFTP | CE | Community | P1 | done | |
| SCP | CE | Community | P2 | done | Through SFTP; legacy `scp -O` needs `connect` and is not audited per file |
| SSH jump hosts / remote relays | CE | Community | P2 | done | Jump hosts, site gateways ([ADR-0042](../adr/0042-site-connectors.md)) and external access portals ([ADR-0043](../adr/0043-access-relay.md)) |
| Telnet | CE | Community | P3 | done | Through the SSH gateway, signed in with the account's password, recorded and checked as an SSH shell ([ADR-0074](../adr/0074-telnet-through-the-ssh-gateway.md)); clear text between the gateway and the device |
| RDP (web) | CE | Community | P3 | done | guacd beside the SSH gateway ([ADR-0067](../adr/0067-remote-desktops-through-guacd.md)); clipboard per actions, no file transfer in the browser; certificates trusted on first use, pinned or checked against an authority ([ADR-0135](../adr/0135-native-rdp-clipboard-drive-and-certificate-checks.md)) |
| RDP native client | EE | Community | P4 | done | mstsc, Remmina, FreeRDP through the gateway ([ADR-0109](../adr/0109-native-rdp-clients.md)), clipboard and exchange drive audited ([ADR-0135](../adr/0135-native-rdp-clipboard-drive-and-certificate-checks.md)); no RemoteApp |
| VNC (web) | CE | Community | P3 | done | guacd ([ADR-0067](../adr/0067-remote-desktops-through-guacd.md)) |
| Kubernetes (kubectl, web) | CE | Community | P3 | kubectl done | [ADR-0072](../adr/0072-kubernetes-gateway.md); kubectl, k9s and Lens with a kubeconfig from the console, each request recorded and checked; exec and attach streams recorded and replayed ([ADR-0084](../adr/0084-kubernetes-stream-recording.md)); no web console for pods yet |
| Web DB workbench (browser SQL) | CE | Community | P3 | done | PostgreSQL, MySQL/MariaDB, SQL Server through the database gateway ([ADR-0073](../adr/0073-sql-workbench.md)) |
| Native DB proxy: PostgreSQL | EE (DB proxy) | Community | P2 | done | Differentiator: native proxy in Community ([ADR-0032](../adr/0032-postgresql-gateway.md)) |
| Native DB proxy: MySQL / MariaDB | EE | Community | P2 | done | [ADR-0033](../adr/0033-mysql-gateway.md) |
| Native DB proxy: Redis / Valkey | EE | Community | P3 | done | [ADR-0060](../adr/0060-redis-gateway.md) |
| Native DB proxy: MongoDB | EE | Community | P3 | done | [ADR-0064](../adr/0064-mongodb-gateway.md); standalone view, no transactions through drivers |
| Native DB proxy: SQL Server | EE | Community | P3 | done | [ADR-0065](../adr/0065-sqlserver-gateway.md); TDS 7.2 to 8.0, whole connection encrypted; no Windows or Entra sign-in, no MARS |
| Native DB proxy: Oracle | EE | Community | P5 | partial | SQL workbench only ([ADR-0088](../adr/0088-oracle-workbench.md)); native clients need the TNS proxy, not started |
| ClickHouse, other DBs | CE/EE | Community | P5 | not started | |
| Remote applications (Windows RemoteApp-based web/desktop apps) | EE | Premium (to decide) | P5 | not started | Needs Windows publishing host |
| Web application access with credential filling | EE | Community | P4 | done | Form or HTTP authentication filled by the bastion's browser ([ADR-0125](../adr/0125-web-interfaces-as-assets.md)) |
| Desktop client launcher (protocol handler) | CE | Community | P3 | not started | |

## 5. Sessions and audit

| Capability | JS | BastionOS edition | Phase | Status | Notes |
|---|---|---|---|---|---|
| Online sessions list | CE | Community | P1 | done | |
| Session recording and replay (SSH) | CE | Community | P1 | done | Encrypted at rest |
| Session replay (RDP/VNC) | CE | Community | P3 | done | Encrypted recording of what the browser was sent, replayed in the console ([ADR-0067](../adr/0067-remote-desktops-through-guacd.md)); no live view yet |
| Live monitoring | CE | Community | P2 | done | [LIVE-MONITORING](../features/LIVE-MONITORING.md): reason + audit events, read-only |
| Session sharing (observer, control grant) | CE | Community | P2 | done | [SESSION-SHARING](../features/SESSION-SHARING.md): invitation bound to a member, control bounded by the invitee's own access, lines attributed |
| Admin termination | CE | Community | P1 | done | |
| Command records | CE | Community | P1 | done | |
| File transfer logs | CE | Community | P1 | done | |
| Login logs, operation logs, password change logs | CE | Community | P1 | done | |
| Replay storage on S3-compatible | CE | Community | P1 | done | [ADR-0010](../adr/0010-object-storage.md) |
| Command storage in Elasticsearch | CE | Community (export) | P2 | done | Export, not primary storage ([ADR-0050](../adr/0050-audit-export.md)) |
| Syslog / SIEM forwarding | CE | Community | P2 | partial | Loki, Elasticsearch, OpenSearch, Syslog and NATS JetStream ([ADR-0050](../adr/0050-audit-export.md)); destinations per installation |
| Video export of recordings | EE | Premium (Compliance Center) | P5 | not started | |
| Session watermarking | CE | Community | P3 | done | Console screens, per organization ([ADR-0071](../adr/0071-session-watermark.md)) |
| Tamper-evident audit chain | — | Community | P2 | done | Differentiator ([ADR-0011](../adr/0011-audit-pipeline.md)), checkpoints signed |
| Reports, dashboards | EE | Community (basic), Premium (Compliance Center) | P3/P4 | partial | Access recertification campaigns and evidence packs (ISO 27001, SOC 2, NIS2 guide) done ([ADR-0079](../adr/0079-module-recertification-and-evidence.md)); scheduled reports later |

## 6. Operations

| Capability | JS | BastionOS edition | Phase | Status | Notes |
|---|---|---|---|---|---|
| Job center: ad hoc commands | CE | Community (ADR-0035) | P2 | done | One command on up to 500 accounts, each target an ordinary recorded connection |
| Job center: playbooks, scheduled jobs | CE | Premium (to decide) | P5 | not started | Product decision needed; high risk surface |
| Docker Compose install | CE | Community | P0 | done | |
| Kubernetes / Helm | CE (community chart) | Community | P0 | done | Drilled on kind (`scripts/ha-kind.sh`) |
| HA deployment | EE | Community (design), Premium (Operations & HA drills) | P2/P4 | partial | HA itself is not paywalled; the installation's state for Operations & HA, its console page (incidents, recovery drills, diagnostics bundle) done ([ADR-0080](../adr/0080-module-operations-state.md)) |
| Component monitoring | CE | Community | P2 | partial | Prometheus metrics and OpenTelemetry traces; dashboards later |
| Email / notification settings | CE | Community | P1 | not started | |
| Interface theming / branding | EE | Premium (to decide) | P5 | not started | |
| License management | EE | Community (verifier) | P1 | done | Verifier, import, seats ([ADR-0013](../adr/0013-licensing.md)) |
| Air-gapped installation | CE | Community | P3 | done | Offline bundle ([ADR-0066](../adr/0066-air-gapped-bundle.md)) |

## 7. Beyond parity (BastionOS differentiators)

- Native DB proxy, organizations, SSO/AD sync and HA design in Community.
- OpenBao-native secrets with dynamic credentials and SSH certificates.
- Tamper-evident audit with signed checkpoints.
- Reliable export with delivery health in the UI.
- Policy simulation before enabling command and access rules.

## 8. Explicitly not claimed

- Transparent migration of active TCP/SSH/SQL sessions on gateway failure.
- Absolute command blocking by regex.
- Semantic row-level security by SQL parsing.
