# Documentation

Specifications, decisions and guides. What is implemented, and how far, is
tracked in [STATUS.md](STATUS.md): a specification listed here is not a
promise that every part of it is built.

## Guides
- [Getting started (administrators)](guides/GETTING-STARTED.md)
- [Connecting through BastionOS (users)](guides/CONNECTING.md)

## Status and analysis
- [Engineering rules](ENGINEERING-RULES.md)
- [Implementation status](STATUS.md)
- [Inception gap analysis](analysis/GAP-ANALYSIS.md)
- [Oracle through the database gateway: feasibility](analysis/ORACLE-FEASIBILITY.md)

## Architecture
- [Target architecture](architecture/ARCHITECTURE.md)
- [API and event contracts](architecture/API-AND-EVENTS.md)
- [Gateway architecture](architecture/PROTOCOL-GATEWAYS.md)
- [Internal mTLS between components](architecture/INTERNAL-MTLS.md)
- [Observability: metrics and traces](architecture/OBSERVABILITY.md)
- [Architecture decision records](adr/README.md)

## Feature specifications
- [Database schema, migrations and tenant isolation](features/DATABASE-SCHEMA.md)
- [Local authentication and browser sessions](features/LOCAL-AUTHENTICATION.md)
- [API tokens](features/API-TOKENS.md)
- [Sign-in rules](features/SIGN-IN-RULES.md)
- [Second factor (TOTP)](features/MFA.md)
- [Inventory: assets, nodes and accounts](features/INVENTORY.md)
- [Account secrets in OpenBao (write-only)](features/ACCOUNT-SECRETS.md)
- [Manual password rotation](features/PASSWORD-ROTATION.md)
- [SSH certificates](features/SSH-CERTIFICATES.md)
- [Session watermark](features/SESSION-WATERMARK.md)
- [SQL workbench](features/SQL-WORKBENCH.md)
- [SSH gateway](features/SSH-GATEWAY.md)
- [SSH session recordings](features/SSH-RECORDINGS.md)
- [Search in session recordings](features/RECORDING-SEARCH.md)
- [SSH file transfers](features/SSH-FILE-TRANSFERS.md)
- [SSH command records](features/SSH-COMMANDS.md)
- [Web terminal](features/SSH-WEB-TERMINAL.md)
- [Remote desktops (RDP, VNC)](features/REMOTE-DESKTOPS.md)
- [Web administration interfaces (web sessions)](features/WEB-SESSIONS.md)
- [License verification](features/LICENSE-VERIFICATION.md)
- [Access policies: who may connect to what, and when](features/ACCESS-POLICIES.md)
- [SSH audit and command policy](features/SSH-AUDIT-AND-SESSION-CONTROL.md)
- [Command policies](features/COMMAND-POLICIES.md)
- [Data masking](features/DATA-MASKING.md)
- [Ad hoc commands](features/ADHOC-COMMANDS.md)
- [Live monitoring](features/LIVE-MONITORING.md)
- [Session sharing](features/SESSION-SHARING.md)
- [Database gateway](features/DATABASE-GATEWAY.md)
- [SSO, Active Directory and group/user sync](features/IAM-SSO-AD-SYNC.md)
- [Unlimited assets and user seat packs](features/USER-SEAT-PACKS-AND-ASSETS.md)
- [Audit delivery to Loki, ELK and OpenSearch](integrations/AUDIT-EXPORT.md)
- [OpenBao: machine identity, policies and preflight](integrations/OPENBAO.md)
- [Deployment and HA](deployment/DEPLOYMENT-AND-HA.md)
- [Audit retention](deployment/AUDIT-RETENTION.md)
- [Recording retention](deployment/RECORDING-RETENTION.md)
- [Recording storage: your own S3 bucket](deployment/RECORDING-STORAGE.md)
- [Backup and restore](deployment/BACKUP-RESTORE.md)
- [Releasing a version](deployment/RELEASING.md): tags, images, the Enterprise archive, the installer's default
- [Web console](features/WEB-CONSOLE.md)

## Product, security and quality
- [JumpServer parity matrix](product/JUMPSERVER-PARITY.md)
- [Threat model](security/THREAT-MODEL.md)
- [Cryptographic inventory](security/CRYPTO-INVENTORY.md): algorithms, keys, protocol exceptions, rotation
- [Internal penetration test, November 2026](security/PENTEST-2026-11.md)
- [Internal penetration test, 25 November 2026](security/PENTEST-2026-11-25.md)
- [Internal penetration test, 30 November 2026](security/PENTEST-2026-11-30.md)
- [Test strategy](quality/TEST-STRATEGY.md)
- [Definition of Done](quality/DEFINITION-OF-DONE.md)
- [Failure drills](quality/FAILURE-DRILLS.md)
- [Performance baseline](quality/PERFORMANCE-BASELINE.md)
- [Third-party licence review](legal/THIRD-PARTY-LICENSES.md)

## Planning
- [Roadmap](planning/ROADMAP.md)
- [Prioritized backlog](planning/BACKLOG.md)
