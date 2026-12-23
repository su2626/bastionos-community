# BastionOS — engineering rules

Rules that every change to the core follows. Contributors read them with
[CONTRIBUTING.md](../CONTRIBUTING.md) and the docs of the area they touch.

- The core is open source under the GNU AGPL v3 (`AGPL-3.0-only`, ADR-0118); the Enterprise build is built on it under a commercial license, so never add a GPL or AGPL dependency, and do not copy code from JumpServer or other projects without license review. Every new source file starts with the SPDX header (`scripts/license-headers.sh`). Contributions are merged only once their author accepted the CLA.
- Read README.md and all relevant docs before changes. State what is implemented versus specified.
- OpenBao integration, authentication, authorization, MFA, auditing, session recording, transfers and command control are core requirements, not license-gated.
- Implement independent SSH/SFTP and **native database** relays: SQL tools must connect using native protocols, not only SSH tunnels.
- Session sharing requires explicit permission, expiry, participant identity and auditable handover.
- Command allow/deny rules support exact/substring/regex; command filtering alone cannot enforce a complete OS security boundary. Defend with upstream privileges and restrictions.
- Emit structured, versioned, tamper-evident audit events with safe redaction. Provide reliable export to Loki, Elasticsearch, OpenSearch and Syslog.
- Never log plaintext credentials, session tokens or OpenBao secrets; define retention and consent for terminal recordings.
- Compose and Helm must deploy consistent OCI images. Design HA and disaster recovery from phase 0.
- No privileged containers by default. Test control plane and gateways with real clients and load-balancer failure.
- Signed license expiry or Control Center outages never disable core privileged access or critical security controls.
- Update requirements, tests and docs together; add acceptance criteria to each feature.

- Editions are set by the product owner (2026-11-24, ADR-0098): Community, Enterprise Basic, Standard, Ultimate. Never gate LDAP/LDAPS, Active Directory user/group synchronization, mapping or MFA behind an edition; OIDC/SAML SSO is Enterprise Basic.
- The core is published as open source (ADR-0111, ADR-0118): never add the implementation of an Enterprise function to it. The core holds the API contract, types, an interface per function and what keeps an installation working in Community; the implementation goes to `bastionos-premium/enterprise/<service>`, and `api.Server.built` must refuse the function when it is absent.
- Count seats only for entitled enabled human privileged users; directory-synced identities without session entitlements are not billable seats.
- The asset cap is the signed `max_assets` (the edition's by default, chosen at issuance, ADR-0159), over the total of the bastion: past 7 days of overage only additions are refused; nothing that exists is ever cut.
