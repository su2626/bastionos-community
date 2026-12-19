# Threat model

Status: **reviewed at the P4 phase gate (2026-11-21)**; started in P0. Method: STRIDE per trust boundary, reviewed at each
phase gate and whenever a component or boundary changes. Owner: security
lead.

## 1. Assets to protect

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Target credentials (passwords, SSH keys, DB credentials) | Direct privileged access to customer infrastructure |
| A2 | Authorization policies and group mappings | Define who can reach what |
| A3 | User authenticators (passwords, MFA seeds, sessions, API tokens) | Impersonation |
| A4 | Session recordings, command and query logs | Personal data, secrets typed in sessions, forensic evidence |
| A5 | Audit trail integrity | Non-repudiation, compliance |
| A6 | OpenBao unseal material and root/admin tokens | Access to all secrets |
| A7 | License signing keys (vendor side) | Forged licenses, trust in the product |
| A8 | Gateway host keys and internal mTLS keys | MITM of users or of internal traffic |
| A9 | Availability of privileged access | Operations depend on the bastion |

## 2. Actors

External attacker on the network; authenticated low-privilege user; malicious
or careless administrator; compromised target host; compromised IdP or
directory; compromised gateway container; compromised site connector, or a stolen
connector token; compromised access relay; compromised premium module;
compromised source of an inventory import (NetBox, hypervisor, cloud API);
customer or attacker on the Control Center's portal; forged billing events;
supply-chain attacker (dependency, image, CI); insider at the vendor
(licensing).

## 3. Trust boundaries

```mermaid
flowchart LR
  U((User)) -- TB1: Internet/LAN --> EDGE[Ingress / L4 LB]
  EDGE -- TB2 --> CP[Control plane]
  EDGE -- TB2 --> GW[Gateways]
  GW -- TB3: mTLS --> CP
  CP -- TB4 --> BAO[(OpenBao)]
  GW -- TB4 --> BAO
  CP -- TB5 --> PG[(PostgreSQL)]
  GW -- TB6 --> T[Targets]
  SC[Site connector] -- TB10: TLS, dials out --> GW
  SC -- TB6 --> T
  U -- TB1: Internet --> AR[Access relay]
  ENT[Relay entry] -- TB11: SSH, dials out --> AR
  SC -- TB10: TLS through a portal, ADR-0142 --> AR
  ENT -- TB2: TLS + PROXY --> GW
  ENT -- TB2 --> EDGE
  CP -- TB7 --> IDP[IdP / LDAP / AD]
  CP -- TB8 --> SINK[SIEM sinks]
  CP -. TB9 offline file .- LIC[License from vendor]
  CP -- TB12: mTLS --> MOD[Premium modules]
  MOD -- TB13: HTTPS --> SRC[Inventory and cloud APIs]
  GW -- loopback --> GD[guacd]
  GW -- mTLS --> WB[web-browser]
  WB -- per-session proxy --> GW
  CUST((Customer)) -- TB14: Internet --> CC[Control Center]
  STRIPE[Stripe] -- TB15: signed webhooks --> CC
  CC -. TB9 .- LIC
```

TB12 to TB15 were added at the P4 gate: premium modules, the sources they
read, and the vendor's Control Center (issuance, billing, portal). The
graphical protocols (P3) stay inside TB6: guacd listens on the gateway's
loopback and dials no target.

## 4. STRIDE analysis (main threats)

| ID | Boundary / component | STRIDE | Threat | Mitigation (planned) | Phase |
|---|---|---|---|---|---|
| T1 | TB1 UI/API | S | Credential stuffing, phishing of admins | MFA enforced for admins by default, lockout, rate limits, WebAuthn | P1 |
| T2 | TB1 UI | T/E | XSS, CSRF leading to admin actions | Strict CSP, React escaping, SameSite=Strict cookies, CSRF tokens, no tokens in JS storage | P1 |
| T3 | TB1 SSH gateway | S | User connects to a target they chose rather than an authorized one | Target resolved by control plane decision only ([ADR-0005](../adr/0005-gateway-authorization.md)) | P1 |
| T4 | TB1 SSH gateway | S | MITM between user and gateway | Published gateway host key fingerprints, host key persisted in OpenBao, SSH certificate host keys optional | P1 |
| T5 | TB6 targets | S | MITM between gateway and target | Known-hosts per asset with TOFU disabled by default; host CA support | P1 |
| T6 | TB2 API | E | Broken object-level authorization, cross-org access | Central authz middleware, org scoping + RLS, cross-org test suite | P1 |
| T7 | TB2 API | T | Injection (SQL, LDAP filter, command, header) | Parameterized queries only, LDAP escaping (RFC 4515), no shell execution, input validation by schema | P1 |
| T8 | TB3 gateway↔CP | S/T | Rogue gateway or forged decision | mTLS with workload identity, short-lived certs, decision IDs bound to gateway identity | P1 |
| T9 | TB4 OpenBao | I | Over-privileged component tokens | One policy per role, gateway can only unwrap, policies tested in CI | P1 |
| T10 | TB4 OpenBao | D | OpenBao outage blocks access | Fail closed for new sessions, established sessions continue, HA Raft, runbook, documented break-glass | P1/P2 |
| T11 | Gateway | I | Credentials leak via logs, core dumps, env | No credentials in logs (redaction tests), memory only, core dumps disabled, read-only FS | P1 |
| T12 | Gateway | E | Memory corruption or parser bug in protocol handling | Go memory safety, fuzzing of protocol parsers, per-gateway isolation, non-root, no capabilities | P1+ |
| T13 | Commands | E | Bypass of command filtering (aliases, encodings, scripts, sub-shells) | Documented limitation, host least privilege, parse-aware checks where possible, bypass test suite | P2 |
| T14 | Commands | D | ReDoS via administrator regex | Go RE2 engine (linear time), pattern length and count limits, evaluation timeout | P2 |
| T15 | Recordings | I | Unauthorized replay, exfiltration from S3 | Envelope encryption before upload, `audit:replay` permission, replay audit events, signed short-lived URLs never exposed to browser | P1 |
| T16 | Audit | R/T | Admin deletes or edits audit events | Append-only tables (no UPDATE/DELETE grants for app role), hash chain + signed checkpoints, export to external SIEM | P2 |
| T17 | Audit | D | Sink outage leads to silent loss | Outbox, JetStream durability, spool, loss alerts, degraded mode blocks new sessions | P2 |
| T18 | Session sharing | E | Observer takes control, invite link leakage | Invite bound to identity, expiry, observer default, explicit control grant, revocation; implemented (ADR-0037): single-use tickets from the invitee's own MFA session, control bounded by the invitee's own access decision, rechecked at each heartbeat, lines attributed | P2 |
| T19 | Live monitoring | I | Abusive surveillance by admins | Separate permission, mandatory reason, audit event, optional user notification | P2 (done without notification: [ADR-0036](../adr/0036-live-monitoring.md)) |
| T20 | TB7 IdP/LDAP | S | Account linking confusion, IdP claim injection | Immutable IDs (objectGUID/entryUUID/sub+iss), strict issuer/audience, signed assertions, replay protection | P1/P2 |
| T21 | TB7 LDAP | I | Plaintext bind, bind credential leak | LDAPS/StartTLS required, CA pinning option, bind secret in OpenBao | P1 |
| T22 | Directory sync | E | Stale directory data keeps access for disabled users | Freshness limit, fail-safe when stale, revocation of existing sessions per policy | P1 |
| T23 | TB8 exports | I | SIEM receives secrets | Redaction rules applied before export, tests with canary secrets | P2 |
| T24 | TB9 licensing | T | Forged or rolled-back license / trust registry | Ed25519 signatures, root-signed registry with monotonic version, `kid` validation | P1 |
| T25 | Licensing | D | License expiry or vendor outage cuts access | Verifier never gates core; tests prove core works with no/expired/invalid license | P1 |
| T26 | Licensing | I | Usage telemetry leaks customer data | Counts only; schema allow-list; offline reports user-inspectable | P1 |
| T27 | Supply chain | T | Malicious dependency or image | Pinned versions and digests, `govulncheck`, Trivy, SBOM, cosign signatures, Dependabot/Renovate, license allow-list | P0 |
| T28 | CI | E | Secrets exposed in CI, poisoned PR workflows | Least-privilege `GITHUB_TOKEN`, no secrets on `pull_request` from forks, pinned actions by SHA | P0 |
| T29 | Containers | E | Container escape | Non-root, no capabilities, read-only FS, seccomp, no privileged pods; Pod Security "restricted" | P0 |
| T30 | Multi-org | I | Cross-organization data in caches, events, S3 prefixes | org_id in every key/subject/prefix, tests | P1 |
| T31 | TB10 connector listener | S | Someone who is not the site's connector opens a link (guessed or stolen token) | 256-bit token shown once, only its SHA-256 stored; the connector's own host key trusted on first use and then required, so a stolen token from another machine is refused and audited; a new token or a disabled connector drops the open links within 30 s; the answer never says why a link is refused ([ADR-0042](../adr/0042-site-connectors.md)) | P2 |
| T32 | TB10 connector | I/T | A compromised connector reads or changes sessions, or sends them to another host | The connector carries SSH between gateway and target and holds no key of it: no credential, command or recording reaches it; the target's host key is checked by the gateway, so a stream sent elsewhere is refused. It can cut or refuse sessions | P2 |
| T33 | TB10 connector | E | A compromised central BastionOS uses the link to move inside the site | The connector accepts `direct-tcpip` only, to the networks and ports of its own allow list (required, checked on the resolved address), and logs refusals at the site; no shell, command or forwarding back | P2 |
| T34 | TB10 connector listener | D | Flood of the listener open to the sites | One line of 512 bytes within 10 s before the token, 128 pending links, 8 links per connector, an address shut out after 10 failures in a minute; the listener is off by default | P2 |
| T35 | TB11 access relay | I/T | A compromised relay reads or changes external users' sessions | The relay never ends TLS or SSH: HTTPS ends on the central entry with a key the relay does not hold, SSH on the central gateway; the relay holds no account, right or secret besides its own link key ([ADR-0043](../adr/0043-access-relay.md)) | P2 (spec) |
| T36 | TB11 access relay | S | Whoever controls the relay's address obtains a certificate for the public name and reads web sessions | CAA records limited to one authority, DNS validation and the account (RFC 8657); certificate transparency watched; HSTS; SSH clients pin the gateway's host key | P2 (spec) |
| T37 | TB11 access relay | E | The Internet-facing entry is used to sign in as an administrator, or to reach the rest of the central BastionOS | Sessions through a relay are marked and accept external members only, who hold no administrative role; the marker only restricts and is set by the central entry; break-glass refused; each channel type goes to one fixed destination; the central BastionOS dials out and opens no port | P2 (spec) |
| T38 | TB11 access relay | S | Another machine poses as the relay, or as the central entry | SSH link with keys pinned on both sides: the relay's key in the console, the entry's key in the relay's configuration; a wrong key is refused and audited | P2 (spec) |
| T39 | TB1 access relay | D | Flood from the Internet | Limits at the relay per address and in total, 10 s to send something, connections closed while no link is held; the relay disabled from the console (and by panic mode) cuts its links | P2 (spec) |
| T40 | TB11 access relay | R | A compromised relay lies about users' addresses | Addresses reported by a relay are recorded as such; rate limits that count on them also count per account | P2 (spec) |
| T41 | TB6 desktops | S/I | RDP server not authenticated, so a MITM between gateway and desktop reads the session | guacd on the gateway's loopback only, the gateway dials the desktop itself by the asset's route, the credential never reaches the browser ([ADR-0067](../adr/0067-remote-desktops-through-guacd.md)); the certificate is trusted on first use then required, read by the gateway and checked again by guacd on its own connection, no downgrade to standard RDP security ([ADR-0083](../adr/0083-rdp-certificate-pinning.md)) | P5 (first connection trusted, as for SSH) |
| T42 | TB1 desktops | E | Clipboard or file transfer used to move data around the policy | Clipboard follows the policy's `upload`/`download` actions; file transfer refused | P3 |
| T43 | TB6 Telnet | I | Device password and session readable on the network between gateway and device | Gateway on the device's network or through a site connector; password never echoed or recorded; only a shell, no exec, subsystem or forwarding ([ADR-0074](../adr/0074-telnet-through-the-ssh-gateway.md)); clear text is inherent to Telnet | P3 (accepted, §5) |
| T44 | TB1 Kubernetes | S/E | A connection token used for another cluster, or a service account token leaking to the client | The client holds only a connection token (1 to 24 h, revocable); the gateway unwraps the cluster token and verifies the API server's certificate; every request decided and recorded ([ADR-0072](../adr/0072-kubernetes-gateway.md)); exec and attach streams recorded like SSH sessions, a stream that cannot be read or recorded refused ([ADR-0084](../adr/0084-kubernetes-stream-recording.md)) | P5 |
| T45 | TB1 SQL workbench | S | Workbench WebSocket opened by another site or another session | Single-use ticket of mode `sql`, bound to the console session, the user, account and asset, redeemed once by the database gateway; origin checked; same policies and records as native clients ([ADR-0073](../adr/0073-sql-workbench.md)) | P3 |
| T46 | TB12 modules | S/E | A rogue service poses as a module, or a module asks for more than its role | Certificate `module/<id>` from the internal CA, exact identity checked both ways; a small module API (grants, members, accounts, catalog, audit events), no secrets, sessions, recordings or policies ([ADR-0075](../adr/0075-premium-modules-and-module-grants.md)) | P4 |
| T47 | TB12 modules | E | A compromised module grants itself or others access | Module grants are one user on one account, at most 31 days, read-only, audited, deletable by an administrator; created only while the license entitles the module; refused during a freeze | P4 |
| T48 | TB12 modules | S | Forged caller headers (`X-Bastion-User`, permissions) | Trusted by a module only on a connection whose peer is the control plane; the control plane sets them after its own authentication | P4 |
| T49 | TB12 modules | D | A module or license outage blocks access or keeps it open | Grants keep working until their end; revocation, expiry and the core never depend on the module; reading, cancel and revoke stay open after the license expires | P4 |
| T50 | TB13 sources | I | Source credentials (cloud keys, API tokens) stolen from the module | Sealed with the module's key in its own database, never returned, required again when the URL changes; read-only roles documented (`ec2:DescribeInstances`, Reader, Compute Viewer) (premium ADR-0004, ADR-0007) | P4 |
| T51 | TB13 sources | S/T | A malicious or spoofed source injects assets, or the module is turned against internal hosts (SSRF) | https only, TLS verified, no redirect, no proxy, no loopback; cloud endpoints fixed per provider and next links kept on the same host; imported items are only names, addresses and descriptions, written as the source's owner with `assets:write`, refused during a freeze | P4 |
| T52 | Rotation | E | A scheduled rotation run for someone who lost the right | Rotations requested in the owner's name; `secrets:write` and access checked again when a gateway takes the job ([ADR-0077](../adr/0077-module-rotations.md)) | P4 |
| T53 | Evidence | R/T | An evidence pack altered after download | Digest (SHA-256) of the bytes audited at creation and shown at download; packs at most 4 MiB (premium ADR-0005) | P4 |
| T54 | TB14 Control Center | E | Staff API reached from the Internet, or a forged license issued | Staff API on a private listener only, staff tokens per role (viewer, issuer, admin), append-only chained audit; licenses signed by OpenBao Transit and verified again against the trust registry before delivery; the root key made offline by a ceremony outside the image (CC ADR-0003) | P4 |
| T55 | TB15 billing | T | Forged or replayed payment events mint licenses | Webhook signatures verified, events stored once (idempotent), state fetched again from Stripe, reconciliation issues licenses and never revokes; live keys refused in code until the go-live (CC ADR-0004) | P4 |
| T56 | TB14 portal | S | Customer account takeover on the portal | Portal accounts `usr-` with mandatory TOTP, separate from staff; the portal API on the public listener, the merchant dashboard on the private one only (CC ADR-0005, ADR-0007) | P4 |
| T57 | Licensing | E | A development license accepted by a production installation | Development root compiled only with the `devlicense` build tag; published images refuse it ([ADR-0081](../adr/0081-development-license-root.md)) | P4 |
| T58 | Rotation | D/T | A key rotation locks the account out, or widens what its key may do | The new key is added beside the current one with the same options, checked by signing in, and the current key removed only then; writes atomic and size-checked; a key never on a command line ([ADR-0085](../adr/0085-ssh-key-rotation.md)) | P5 |
| T59 | Rotation | E/T | A push turns the privileged account into a way to take over any account of the asset, or writes as root where the account controls the path | Only an active privileged account of the same asset, the decision made for it (`connect`) with `secrets:write` and the Secrets Autopilot entitlement; names checked before any command; keys written as the account through `su`, never as root; sudo password on standard input, checked first; an outdated gateway refused ([ADR-0086](../adr/0086-account-push.md)) | P5 |
| T60 | Security Intelligence | I | The module, or whoever holds its certificate, reads more than it needs: secrets, commands or other organizations' data | Read-only routes for `module/security-intelligence` only, the entitlement checked; sign-ins and access decisions projected to names, addresses, outcomes and reason codes; account facts without secret or reference; findings forwarded with the caller's security permissions in their organization ([ADR-0087](../adr/0087-module-security-activity.md)) | P5 |
| T61 | Database | T/I | An Oracle statement escapes the command policies or its record, or the link to the server is read | The workbench cuts and checks the whole script as Oracle reads it (`q'…'`, lone `/`) before any of it runs, records each statement before it is sent, refuses unrecorded ones; no token or listener for native Oracle clients; native encryption asked for (`prefer`) or required, verified TCPS in `verify-full` ([ADR-0088](../adr/0088-oracle-workbench.md)) | P5 |
| T64 | TB6 targets | E | An administrator of one organization creates a certificate account on another organization's database server, with a user name that server trusts | The subject carries the account's organization (`serialNumber`), which OpenBao issues, the gateway checks and the server must require: `clientname=DN` with a map in PostgreSQL, `REQUIRE SUBJECT` in MySQL, the full DN in MongoDB ([ADR-0090](../adr/0090-database-client-certificates.md), [PT-07](PENTEST-2026-11.md)). Each database has its own authority ([ADR-0091](../adr/0091-one-authority-per-database.md)): another asset's certificate, of any organization, fails the server's handshake | P5 |
| T63 | TB6 targets | S/I | The client certificate of a certificate account is stolen, or presented to a server that is not the one meant | Issued per connection by OpenBao with response wrapping, for the account's user name, 5 minutes, client use only, never stored; unwrapped once by the gateway, which checks the name and the lifetime; presented only to a server verified in `verify-full`; only the control plane can have the PKI role sign ([ADR-0090](../adr/0090-database-client-certificates.md)) | P5 |
| T62 | TB11 access relay | S/E | A compromised relay claims a user's address to satisfy a rule limited to source addresses | The reported address is recorded, never matched: through a relay, an allow limited to source addresses does not hold and a deny limited to them does ([ADR-0043](../adr/0043-access-relay.md), [PT-01](PENTEST-2026-11.md)) | P5 |
| T65 | Hypervisor import | S/I | The control plane turned against internal hosts (SSRF) by a hypervisor URL, the credential sent elsewhere, or a spoofed hypervisor injecting assets | https only, `/` or `/sdk` path; every connection through the target guard (loopback, link-local, multicast, the stack's services, `BASTION_TARGET_DENY` refused on the address dialled); no redirect, no proxy; answers bounded, failures as codes, never echoed; TLS verified or pinned to a certificate the administrator compared; credential never stored or logged; `assets:write` only, audited; imported items are names, addresses (guarded) and descriptions (ADR-0121) | 1.5.9 |
| T66 | TB6 web sessions | I/E/S | The isolated browser of a web session (ADR-0125) used to reach another machine, the stack's services or the Internet; the stored password read by the user; a spoofed interface collecting it | Browser on its own network (Compose `browser`, Helm NetworkPolicy) with the SSH gateway as its only way out; per-session CONNECT proxy opening the asset's origin only, from the browser's address only, dialed through the address guard; every name resolved to nothing but the proxy; password from OpenBao to the browser service over mTLS, typed through the debugging pipe, never sent to the user, filled only on the asset's origin; certificate public key pinned on first use, no click past an error; managed policies (no developer tools, downloads, file dialogs, password manager); fresh profile in a tmpfs per session; recorded like a desktop | 1.5.9 |
| T67 | TB10/TB11 site gateway through a portal | I/S | A compromised external access portal reads a site gateway's token or sessions, poses as one, or sends a link elsewhere | The portal reads only the ClientHello (sent in clear) to choose the channel; TLS ends on the central relay entry with the public name's key, which the portal does not hold; the token and the pinned host key are checked by the central gateway as for a direct link; the entry maps the connector channel to the gateway's listener behind the front only ([ADR-0142](../adr/0142-site-gateways-through-external-access-portals.md)) | 1.6.0 |
| T68 | TB10/TB11 site gateway through a portal | R/D | A compromised portal lies about a site gateway's address, or cuts the links | Reported addresses are recorded as such and only feed the gateway's limits per address; a site gateway lists several portals, or a portal and the console's own name, and its links move to the next address on failure; disabling a portal or the targeted freeze cuts the site gateways that link through it alone | 1.6.0 |

## 5. Residual risks accepted (to be confirmed by the product owner)

- Command filtering is best-effort (T13).
- A fully compromised control plane can read every credential it brokers
  (inherent to credential injection); mitigated by hardening, audit and
  dynamic/short-lived credentials where targets support them.
- Active sessions are lost when their gateway fails.
- A compromised access relay sees who connects, from where and how
  much, and can cut or refuse connections (T35), site gateways' links
  included when they come through it (T68).
- The first connector to present a new token sets the trusted host key
  (trust on first use, T31); the token travels from the console to the
  site by the administrator's own means.
- Client-side license checks can be patched by a determined customer (R-8).
- Telnet is clear text between the gateway and the device (T43).
- The first desktop to an asset trusts the certificate it is shown, as the
  first SSH connection trusts the host key (T41); so does the first web
  session to an asset with a private certificate (T66).
- Chromium runs without its own sandbox in the web-browser container, and
  the browsers of several web sessions share it: a renderer exploit by a
  hostile interface could reach another session's browser there; the
  container's isolation and its network bound it (T66, ADR-0125).
- A compromised Infrastructure Discovery module can create or rename
  assets as the sources' owners, within their `assets:write` (T51);
  it cannot grant access or read secrets.
- What a user types in a Kubernetes exec or attach (stdin) is not
  recorded, as for SSH sessions; what the container prints is (T44).

## 6. Security requirements derived for P0

- No secrets in Git (gitleaks in CI), images or Helm values.
- Non-root, read-only, capability-free containers; Pod Security `restricted`.
- Dependency and image scanning, SBOM generation in CI.
- Actions pinned, minimal workflow permissions.
- Health endpoints do not leak internals.

## 7. Reviews

| Date | Gate | Outcome |
|---|---|---|
| 2026-11-17 | P0 | Initial model (T1 to T30). |
| 2026-11-21 | P4 | Site connectors and access relays (T31 to T40, from P2) kept; P3 protocols (T41 to T45) and P4 modules, sources and Control Center (T46 to T57) added with TB12 to TB15. Open: RDP certificate verification (T41), recording of Kubernetes exec streams (T44). An external penetration test is planned for P5. |
| 2026-12-17 | 1.6.0 | Site gateways through the external access portals (ADR-0142): T67, T68; the central BastionOS can run without an inbound port. |
