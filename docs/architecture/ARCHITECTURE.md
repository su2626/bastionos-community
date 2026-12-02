# BastionOS target architecture

Status: **Accepted** (P0). Nothing in this document is implemented unless
[STATUS.md](../STATUS.md) says so.

## 1. Principles

1. **Modular control plane, independent data plane.** One control-plane
   binary with internal modules (IAM, inventory, policy, sessions, audit,
   secrets broker, licensing). Protocol gateways are separate processes and
   images that scale on their own ([ADR-0002](../adr/0002-modular-control-plane.md)).
2. **Fail closed.** If a gateway cannot obtain an authorization decision or a
   credential, the new connection is refused.
3. **Gateways never trust the client's choice of target.** The target, account
   and permitted actions come from a decision issued by the control plane
   ([ADR-0005](../adr/0005-gateway-authorization.md)).
4. **Secrets live in OpenBao.** PostgreSQL stores references, never secret
   values ([ADR-0007](../adr/0007-openbao.md)).
5. **Audit is a product feature, not a log.** Audit events are structured,
   versioned, persisted transactionally and delivered at least once
   ([ADR-0011](../adr/0011-audit-pipeline.md)).
6. **Licensing never gates core security.** A missing, expired or
   unverifiable license disables premium modules only
   ([ADR-0013](../adr/0013-licensing.md)).
7. **Same images everywhere.** Compose and Helm deploy the same OCI images and
   the same configuration keys ([ADR-0016](../adr/0016-container-baseline.md)).

## 2. Component view

```mermaid
flowchart LR
  subgraph Clients
    B[Browser<br/>React UI + xterm.js]
    N[Native clients<br/>ssh, sftp, psql, DBeaver, mysql]
    A[API clients / CLI]
  end

  subgraph Edge
    LB7[HTTPS / WSS ingress]
    LB4[L4 load balancer<br/>TCP 2222, 5432, 3306...]
  end

  subgraph ControlPlane[Control plane - stateless replicas]
    API[REST API /api/v1]
    IAM[IAM & AuthN<br/>local, MFA, LDAP, OIDC, SAML]
    POL[Policy engine<br/>RBAC + ABAC]
    INV[Inventory<br/>assets, accounts, zones]
    SES[Session registry<br/>live, share, terminate]
    AUD[Audit writer<br/>outbox + hash chain]
    SEC[Secrets broker]
    LIC[License verifier lib]
    GRPC[Internal gRPC<br/>mTLS]
  end

  subgraph DataPlane[Data plane - independent gateways]
    SSHG[SSH gateway<br/>SSH, SFTP, SCP, web terminal,<br/>RDP and VNC with a guacd beside it]
    DBG[DB gateway<br/>PostgreSQL, MySQL, ...]
    K8G[Kubernetes gateway<br/>a listener of the DB gateway]
  end

  subgraph Workers
    DIR[Directory sync<br/>LDAP, AD, SCIM]
    EXP[Audit exporter<br/>Loki, ES, OpenSearch, Syslog, JetStream]
    REC[Recording processor]
  end

  subgraph State
    PG[(PostgreSQL)]
    VK[(Valkey)]
    NATS[(NATS JetStream)]
    BAO[(OpenBao)]
    S3[(S3-compatible<br/>object storage)]
  end

  subgraph Targets
    T1[Linux / Unix hosts]
    T2[Databases]
    T3[Windows / VNC]
    T4[Kubernetes API]
  end

  B --> LB7 --> API
  A --> LB7
  B -- WSS terminal --> LB7 --> SSHG
  N --> LB4 --> SSHG
  N --> LB4 --> DBG
  API --- IAM & POL & INV & SES & AUD & SEC & LIC
  SSHG & DBG & K8G -- authorize, report --> GRPC
  SSHG & DBG & K8G -- unwrap credential --> BAO
  SSHG --> T1
  DBG --> T2
  SSHG --> T3
  K8G --> T4
  ControlPlane --> PG
  ControlPlane --> VK
  AUD --> NATS
  SSHG & DBG --> NATS
  SSHG --> S3
  EXP --> NATS
  DIR --> PG
  REC --> S3
  SEC --> BAO
```

### Responsibilities

| Component | Responsibility | State |
|---|---|---|
| Control plane | Public API, IAM, policy decisions, inventory, session registry, audit persistence, secret brokering, license verification | Stateless; uses PostgreSQL, Valkey, NATS, OpenBao |
| SSH gateway | Terminates the client SSH connection, authenticates the user, asks for a decision, re-originates SSH to the target with injected credentials, records I/O, evaluates command policies, audits SFTP/SCP | Per-connection memory; recordings streamed to S3 |
| DB gateway | Native wire-protocol proxy per engine; TLS on both sides; credential injection; query metadata audit | Per-connection memory |
| Remote desktops | In the SSH gateway: RDP and VNC desktops of the console through Apache's `guacd` beside it on its loopback, the instructions filtered both ways and recorded ([ADR-0067](../adr/0067-remote-desktops-through-guacd.md)) | Per-connection memory; guacd holds no state |
| Kubernetes gateway | A listener of the DB gateway (ADR-0072): authenticating reverse proxy for the Kubernetes API with the account's token, each request recorded and checked before the cluster sees it | Stateless |
| Audit exporter | In the control plane: reads the audit table in order and delivers to Loki, Elasticsearch, OpenSearch, Syslog and NATS JetStream, with retries that back off and nothing skipped ([ADR-0050](../adr/0050-audit-export.md), [ADR-0061](../adr/0061-audit-relay-to-jetstream.md)) | A cursor per destination and organization (PostgreSQL) |
| Recording processor | Finalizes, indexes and applies retention to recordings | S3 |
| Directory sync worker | LDAP/AD (and later SCIM) user and group synchronization, dry-run, conflict reporting; runs as a control-plane background module with leader election | PostgreSQL, bind credential in OpenBao |
| Web UI | React SPA served as static files by its own image | None |

## 3. Control plane / data plane separation

| Concern | Control plane | Data plane (gateways) |
|---|---|---|
| Who may connect to what | Decides | Enforces the decision |
| Credentials | Requests from OpenBao and wraps them | Unwraps a single-use wrapped token, never stores credentials |
| Audit | Persists and chains | Emits events, streams recordings |
| Scale unit | HTTP request rate | Concurrent connections, bandwidth |
| Exposure | HTTPS only | HTTPS/WSS plus raw TCP listeners |
| Failure impact | New logins and decisions stop; established sessions continue until their decision expires | Sessions on the failed replica drop; clients reconnect to another replica |

The data plane holds **no database credentials for PostgreSQL** and cannot
modify policy. A compromised gateway can affect only sessions that traverse it.

## 4. Connection flow (SSH, native client)

```mermaid
sequenceDiagram
  autonumber
  participant U as User (ssh client)
  participant G as SSH gateway
  participant CP as Control plane (gRPC, mTLS)
  participant B as OpenBao
  participant T as Target host
  participant J as NATS JetStream
  U->>G: SSH handshake (user@asset form, key or password + MFA)
  G->>CP: AuthenticateUser(credentials, source IP)
  CP-->>G: principal, MFA challenge if required
  G->>CP: AuthorizeConnection(principal, asset, account, protocol, source IP)
  CP->>CP: RBAC + ABAC evaluation, time window, network, license-independent
  CP->>B: read secret / issue dynamic credential, response-wrap (TTL 60s)
  CP-->>G: Decision{id, expiry, actions, command policy set, wrapped token}
  G->>B: unwrap(wrapped token)
  B-->>G: credential (memory only)
  G->>T: SSH with injected credential
  G->>J: session.started (decision id, correlation id)
  loop interactive session
    U->>G: keystrokes
    G->>G: command policy evaluation, recording
    G->>T: forwarded input
    G->>J: command.executed / transfer.* events
  end
  G->>J: session.ended
```

Denied decisions, MFA failures and policy denials each produce an audit event
before the connection is closed.

## 5. OpenBao architecture

| Use | Engine / method | Notes |
|---|---|---|
| Privileged account passwords and SSH keys | KV v2 at `bastionos/<org_id>/accounts/<account_id>` | Versioned; checkout and rotation recorded as audit events |
| Short-lived SSH certificates (optional per asset) | SSH secrets engine (signed certificates) | Avoids static keys on targets that trust the CA |
| Database dynamic credentials (optional per asset) | Database secrets engine | Per-session users where the DBA allows it |
| Recording encryption | Transit `datakey` (envelope encryption, AES-256-GCM data keys) | Key per org; rotation without re-encrypting old objects |
| Audit chain checkpoints | Transit `sign` (Ed25519) | Tamper evidence ([ADR-0011](../adr/0011-audit-pipeline.md)) |
| Control-plane identity | Kubernetes auth (Helm) or AppRole (Compose) | Policy: read/write under `bastionos/*`, wrap, transit encrypt/sign |
| Gateway identity | Kubernetes auth or AppRole, separate role | Policy: `sys/wrapping/lookup` and `sys/wrapping/unwrap` only, plus transit `datakey` for recordings |
| Destination credentials for audit export | KV v2 `bastionos/system/exporters/*` | Read by the exporter role only |

Rules:

- Root tokens are used only for initial bootstrap and then revoked.
- Every role has a dedicated least-privilege policy stored in
  `deploy/openbao/policies/` and tested in CI against a dev server.
- **Outage behaviour:** new connections that need a credential fail closed
  with error `SECRETS_UNAVAILABLE`; established sessions continue; the UI and
  API stay available read-only for inventory and audit; health reports
  `degraded`.
- HA: integrated Raft storage, 3 or 5 nodes, auto-unseal via a cloud KMS or
  an HSM (PKCS#11) where available, otherwise Shamir unseal with a documented
  runbook. Backups use Raft snapshots, encrypted and tested by restore.

## 6. Gateway architecture

Every gateway shares one internal library (`libs/go/platform`) that
provides:

- mTLS client to the control plane and decision cache bounded by decision
  expiry;
- OpenBao unwrap client;
- audit event emitter (JetStream, with a bounded local spool on disk);
- recording writer (chunked, encrypted, streamed to S3);
- connection registry for live monitoring, sharing and administrative
  termination (control messages over NATS subject
  `bastion.ctl.session.<session_id>`);
- graceful drain ([ADR-0059](../adr/0059-gateway-drain.md)): on `SIGTERM`
  the gateway marks itself not ready, waits `BASTION_DRAIN_DELAY`, stops
  accepting, waits up to `BASTION_SHUTDOWN_TIMEOUT` for sessions to end, then
  closes those left with reason `gateway_shutdown`.

| Gateway | Library basis (to validate in P1) | Licence |
|---|---|---|
| SSH | `golang.org/x/crypto/ssh`, `github.com/pkg/sftp` | BSD-3, BSD-2 |
| PostgreSQL | `github.com/jackc/pgx/v5/pgproto3` | MIT |
| MySQL / MariaDB | protocol implementation to select (e.g. `go-mysql-org/go-mysql`) | MIT (to verify) |
| RDP / VNC | Apache Guacamole `guacd` beside the SSH gateway, which brokers and records ([ADR-0067](../adr/0067-remote-desktops-through-guacd.md)) | Apache-2.0 |
| Kubernetes | `net/http/httputil` reverse proxy with the account's token, impersonation refused (ADR-0072) | BSD-3 (Go) |

## 7. High availability

| Component | Compose (single node) | Helm (HA) |
|---|---|---|
| Control plane | 1 replica | ≥ 2 replicas, PDB, anti-affinity, HPA on CPU/RPS |
| SSH / DB gateways | 1 replica each | ≥ 2 replicas each, L4 `Service` type `LoadBalancer`, PDB, long `terminationGracePeriodSeconds` |
| Web UI | 1 replica | ≥ 2 replicas behind the ingress |
| PostgreSQL | single container (dev only) | External managed service or CloudNativePG operator (Apache-2.0), synchronous replica, PITR |
| OpenBao | 1 node, raft on a volume, unsealed by a key on the host (test stack only, ADR-0051) | 3/5-node Raft, auto-unseal |
| NATS JetStream | single node | 3-node cluster, replicas = 3 for audit streams |
| Valkey | single node | Sentinel or external managed; Valkey holds only rebuildable state (rate limits, short-lived tickets) |
| Object storage | SeaweedFS (dev) | External S3 with versioning and Object Lock where available |

Statements we make and test:

- Loss of one control-plane replica: no impact on established sessions; new
  requests are served by the remaining replicas.
- Loss of one gateway replica (SSH or database): its sessions drop (TCP
  state cannot move); new connections go to healthy replicas. Not described as "seamless".
  The control plane ends its connections as `gateway_lost` once no
  gateway has reported them for 16 minutes
  ([ADR-0039](../adr/0039-failure-drills-and-lost-gateways.md)).
- Live views (monitoring, shared sessions) work whichever SSH gateway
  replica the console reaches: they are relayed to the replica that holds
  the connection ([ADR-0038](../adr/0038-view-relay-between-gateways.md)).
- Loss of the PostgreSQL primary: writes pause until failover; new sign-ins
  are refused; established sessions stay open while idle, but a command
  line that cannot be recorded is not run and ends its channel, and so does
  an SFTP operation (fail closed, ADR-0025, ADR-0097). An open database
  session stays open, but each statement is refused, never sent, until
  it can be recorded ([ADR-0049](../adr/0049-database-gateway-replicas.md)).
  Ends of connections and recording reports are retried for 15 minutes. Audit events are not
  yet queued in JetStream.
- Loss of OpenBao (or of its leader, during a Raft election): established
  sessions go on; what needs a secret or a recording key fails closed: new
  sign-ins to targets and new channels are refused until it answers again.
  Every replica stays in its load balancer, reporting `degraded`
  ([ADR-0048](../adr/0048-shared-services-lost.md)).
- Loss of object storage: sessions go on and open as usual; recordings
  wait on the gateway's disk and are uploaded within 15 minutes of its
  return; replays of stored recordings fail meanwhile (ADR-0048). A
  gateway that restarts meanwhile settles them when it starts, and reports
  a recording its stop cut as `failed`
  ([ADR-0052](../adr/0052-recordings-kept-over-a-gateway-restart.md); on
  Kubernetes, a restart of the container, not a new pod).
- Loss of NATS or Valkey: no effect yet (neither is used by a feature
  yet); reported as `degraded` (ADR-0048).
- Measured on Compose by the failure drills:
  [FAILURE-DRILLS](../quality/FAILURE-DRILLS.md).
- RPO/RTO targets per topology are defined in the operations guide (P2) and
  rehearsed with a restore test in CI (P2) and in a staging drill (P3).

## 8. Licensing architecture

```mermaid
flowchart LR
  subgraph Vendor[Vendor infrastructure only]
    ROOT[Offline root key<br/>air-gapped, HSM or paper ceremony]
    CC[Control Center]
    TR[OpenBao Transit<br/>Ed25519 operational keys]
  end
  subgraph Customer[Customer installation]
    V[License verifier library<br/>in control plane]
    REG[Embedded trust registry<br/>signed by root]
  end
  ROOT -- signs trust registry: kid list, validity, revocations --> REG
  CC -- sign request --> TR
  TR -- signature --> CC
  CC -- license file, online or offline bundle --> V
  V -- verify signature with kid from registry --> REG
  V -. optional usage snapshot, signed by instance key .-> CC
```

- The customer installation contains **public keys only**.
- The verifier decides which **premium modules** are enabled. It never gates
  login, authorization, gateways, recording, command policy, transfer audit or
  basic export.
- Grace period after expiry: premium modules continue for a configurable
  period (default 30 days), then switch to read-only for their data; no core
  impact.
- Licenses carry **privileged human seat** entitlements (included seats plus
  +5/+10/+25 packs) and module entitlements. They carry **no asset limit**:
  assets are unlimited in every edition and counted for information only
  ([USER-SEAT-PACKS-AND-ASSETS](../features/USER-SEAT-PACKS-AND-ASSETS.md)).
- A seat is a unique enabled human identity with an effective permission to
  open a privileged session. Directory-synced identities without such a
  permission, disabled users and service accounts are not counted. The count
  is computed locally by the control plane from the authorization model.
- SSO (OIDC/SAML), LDAP/AD sync, group mapping and MFA are never license
  checks ([IAM-SSO-AD-SYNC](../features/IAM-SSO-AD-SYNC.md)).
- Usage reports contain counts only (entitled privileged users, asset count,
  instance ID, version, report time). No commands, file contents, asset names,
  addresses or secrets.

Full format: `bastionos-control-center/docs/LICENSE-FORMAT.md`.

## 9. Repository layout (main repository)

```
bastionos/
├── go.work                     # Go workspace
├── services/
│   ├── controlplane/           # Go module: control plane
│   ├── ssh-gateway/            # Go module: SSH gateway
│   └── db-gateway/             # Go module: DB gateway
├── libs/go/license/            # Go module: offline license verifier (standard library only)
├── libs/go/platform/           # Go module: config, logging, health, HTTP server, lifecycle
├── web/                        # React + TypeScript UI (Vite)
├── api/                        # OpenAPI and protobuf contracts (P1)
├── deploy/
│   ├── compose/                # Docker Compose
│   ├── helm/bastionos/         # Helm chart
│   └── openbao/policies/       # OpenBao policies (P1)
├── build/docker/               # Shared Dockerfiles
├── docs/
└── .github/workflows/
```
