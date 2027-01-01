# API and event contracts (v0 draft)

Status: **Proposed**, being formalized in `api/` during P1. The public REST
API now has a contract-first source of truth,
[`api/openapi/bastionos.v1.yaml`](../../api/openapi/bastionos.v1.yaml)
(EP-PLAT-03): it currently covers `GET /system/health` (implemented) and the
`/orgs` operations (planned, they answer `501 NOT_IMPLEMENTED`). Each later
backlog item adds its operations to that file first. Protobuf and event
JSON Schemas follow with the gRPC API and the event bus.

How the contract is used:

- `scripts/generate-api.sh` generates the Go strict server interface and
  models (`services/controlplane/internal/api/apigen`, oapi-codegen) and the
  TypeScript types (`web/src/api-schema.gen.ts`, openapi-typescript). The
  generated files are committed, and the `api contract` CI job fails when
  they are stale.
- The control plane validates every `/api/v1` request against the embedded
  contract (kin-openapi) before the handler runs: unknown paths answer
  `404 NOT_FOUND`, undeclared methods `405 METHOD_NOT_ALLOWED`, and invalid
  parameters or bodies `400 VALIDATION_FAILED` with field errors that name
  the failed constraint but never echo the submitted value.
  Bodies over 1 MiB are refused with `413 PAYLOAD_TOO_LARGE` before they
  are decoded.
- Every error is an RFC 9457 `application/problem+json` body with a stable
  `code`.

Conventions: [ADR-0017](../adr/0017-api-style.md).

## 1. Operational endpoints (all services) — proposed in the P0 socle PR

| Endpoint | Purpose | Success | Failure |
|---|---|---|---|
| `GET /healthz` | Liveness: the process can serve HTTP | `200 {"status":"ok"}` | no response / `503` |
| `GET /readyz` | Readiness: required dependencies OK and not draining | `200 {"status":"ready","checks":{...}}` | `503 {"status":"not_ready","checks":{...}}` |
| `GET /version` | Build information | `200 {"service","version","commit","build_date","go_version"}` | — |
| `GET /metrics` | Prometheus metrics, on a separate port (9090) | `200` text exposition | — |

Readiness check values never include secrets, connection strings or stack
traces.

## 2. Public REST API `/api/v1` (P1+, draft resource map)

| Resource | Main operations | Notes |
|---|---|---|
| `/auth/login`, `/auth/mfa`, `/auth/logout`, `/auth/sso/*` (OIDC), `/auth/saml/*` | session establishment | Cookie-based for the UI |
| `/orgs` | list, get, create, update | System scope |
| `/users`, `/groups` | CRUD, membership, disable | `source` field: `local`, `ldap`, `oidc`, `saml`, `scim` |
| `/orgs/{org}/directories` | LDAP/AD configs, `bind-secret` (write-only), `test`, `syncs` (run, `dry_run`, history), `groups` (search, map) | `directories:read`/`write`; bind password in OpenBao, never returned ([ADR-0029](../adr/0029-directory-sync.md)) |
| `/roles` | admin RBAC roles | |
| `/assets`, `/asset-nodes`, `/zones`, `/platforms` | inventory | |
| `/accounts` | privileged accounts on assets | Secret reference; secret value write-only |
| `/access-policies` | CRUD, `simulate` | [ADR-0006](../adr/0006-authorization-model.md) |
| `/command-policies` | CRUD, `test` | exact, contains, regex (RE2) |
| `/connections` | list, get, `terminate` | live and historical; `monitor-tickets` (ADR-0036), `shares` (ADR-0037) ([SSH-GATEWAY](../features/SSH-GATEWAY.md) §6) |
| `/connections/{id}/recordings`, `/connections/{id}/recordings/{channel}` | list, replay stream (asciicast) | `recordings:read`, every replay audited ([SSH-RECORDINGS](../features/SSH-RECORDINGS.md)) |
| `/connections/{id}/transfers` | list | file operations over SFTP, `sessions:read` ([SSH-FILE-TRANSFERS](../features/SSH-FILE-TRANSFERS.md)) |
| `/connections/{id}/commands` | list | commands observed by the gateway, `sessions:read` ([SSH-COMMANDS](../features/SSH-COMMANDS.md)) |
| `/terminal-tickets` | create | single-use ticket for a web terminal, any member with a complete second factor ([SSH-WEB-TERMINAL](../features/SSH-WEB-TERMINAL.md)) |
| `/database-tokens` | list, create, revoke (`/{tokenId}`) | the caller's connection tokens for database clients, valid 1 to 24 hours, any member with a complete second factor; the token is shown once ([ADR-0032](../adr/0032-postgresql-gateway.md)) |
| `/orgs/{org}/audit-events` | list, search | `audit:read` (or `installation:audit:read`); newest first by `seq` with a cursor; filters `category` (auth, admin, access, session, command, transfer, recording), `outcome`, `actor` (actor ID), `from` (inclusive) and `until` (exclusive); `400` when `from` is not before `until` (EP-AUD-02) |
| `/audit/exporters` | CRUD, health, backlog | |
| `/system/license` | get, import (`PUT`), remove (`DELETE`) | `installation:license:read`/`write`; status, entitlements and seats, refusals as `422 LICENSE_REFUSED` with a `reason`; never returns key material ([LICENSE-VERIFICATION](../features/LICENSE-VERIFICATION.md) §6) |
| `/system/health` | aggregated component health | |

## 3. Internal API: gateway ↔ control plane

Implemented as JSON over the internal mTLS listener, not gRPC (ADR-0005
as amended): see [SSH-GATEWAY](../features/SSH-GATEWAY.md) §2. The draft
below is kept for the fields a decision will grow (actions, command
policy version, recording).

### Original gRPC draft (superseded)

```proto
service GatewayControl {
  rpc AuthenticateUser(AuthenticateUserRequest) returns (AuthenticateUserResponse);
  rpc AuthorizeConnection(AuthorizeConnectionRequest) returns (Decision);
  rpc ReportSession(stream SessionReport) returns (ReportAck);
}

message Decision {
  string decision_id = 1;          // UUIDv7
  bool   allowed = 2;
  string deny_code = 3;            // e.g. POLICY_DENIED, OUTSIDE_TIME_WINDOW
  string principal_id = 4;
  string org_id = 5;
  string asset_id = 6;             // resolved by control plane
  string account_id = 7;
  repeated string actions = 8;     // connect, upload, download, share...
  string command_policy_version = 9;
  bool   record = 10;
  google.protobuf.Timestamp expires_at = 11;
  string wrapped_credential_token = 12; // OpenBao response-wrapped, single use
  repeated string matched_policy_ids = 13;
}
```

Transport: mTLS, gateway identity in the client certificate SAN
(`spiffe://<trust-domain>/gateway/<kind>/<instance>`).

## 4. Event envelope

All events (audit and operational) share one envelope, inspired by
CloudEvents but kept minimal:

```json
{
  "id": "0193a9b0-6c1e-7cc4-9a51-2f3c8d7e1a42",
  "schema": "bastionos.audit.session.started/v1",
  "time": "2026-11-17T10:00:00.123Z",
  "org_id": "…",
  "source": "ssh-gateway/ssh-gw-0",
  "correlation_id": "…",
  "session_id": "…",
  "actor": {"type": "user", "id": "…", "display": "alice"},
  "target": {"asset_id": "…", "account_id": "…", "protocol": "ssh"},
  "outcome": "success",
  "data": {},
  "chain": {"seq": 1042, "prev_hash": "sha256:…"}
}
```

- `id`: UUIDv7, deduplication key.
- `time`: UTC, RFC 3339 with milliseconds.
- `chain` is added by the audit writer, not by producers.
- `data` never contains credentials, tokens, private keys or raw recordings.
  Command text and SQL text are stored only when the organization's policy
  allows it, after redaction rules.

## 5. Event catalogue (v1 draft)

Full schema names are `bastionos.audit.<name>/v<version>`, for example
`bastionos.audit.admin.change/v1`. Implemented so far (ADR-0021):
`auth.login.succeeded`, `auth.login.failed`, `auth.logout`, `admin.change`,
`access.decision`, `session.started`, `session.ended` (EP-SSH-01), `session.terminated` (EP-SSH-05: the administrator is the actor, `data.user_id` the user, `data.reason` the reason), `recording.replayed` (EP-SSH-04: the viewer is the actor, `data.user_id` the user of the session, `data.channel`, `data.recording_id`), `transfer.file` (EP-SSH-03: one per SFTP file operation; the user is the actor; failure for `failed`, `denied` and `interrupted`), `session.command` (EP-SSH-06: one per command; the user is the actor; `data.source` `exec` or `terminal`, `data.command` with secrets redacted, `data.channel`, `data.command_id`; EP-CMD-01: `data.policy_id`, `policy_name`, `policy_version`, `policy_action` when a command policy matched, outcome `failure` for a refused command). `adhoc.run` (ADR-0035: one per ad hoc run; the user is the actor, target `adhoc_run_id`; `data.command` with secrets redacted, `data.redacted`, `data.targets`, `data.refused`, `data.source_ip`). `session.monitor.started`, `session.monitor.ended` (ADR-0036: the watcher is the actor, `data.user_id` the user watched, `data.monitor_id`, `data.reason`; `data.end_reason` at the end). `session.share.invited`, `control_granted`, `control_withdrawn`, `revoked`, `joined`, `left` (ADR-0037: the user, the administrator who revokes or the invitee is the actor; `data.share_id`, `participant_id`, `mode`; `data.join_id`, `end_reason` for joins). `session.command` carries `data.typed_by` for a line an invitee typed in. It carries `data.broadcast` for a line typed in a broadcast of the web terminal (ADR-0148).

| Schema | Producer | Key `data` fields |
|---|---|---|
| `auth.login.succeeded` / `auth.login.failed` | control plane | method (local, oidc, saml, ldap), second_factor, source_ip, reason. Recorded in the system organization; for a user a directory or an identity provider owns, a copy is also recorded in that organization, for its administrators (`bastionos_user_owner`, migration 0028) |
| `auth.logout` | control plane | (session in `session_id`) |
| `auth.mfa.enrolled` / `auth.mfa.reset` | control plane | factor type |
| `directory.sync.completed` / `directory.sync.failed` | control plane | directory_id, created, updated, disabled, conflicts |
| `access.decision` | control plane | decision_id, allowed, reason, matched_policy_ids, actions (ADR-0024), command_policies (`id@version`, ADR-0034) |
| `access.policy_ending` | control plane | an allow policy ends within a week, once per end (ADR-0127): target `access_policy_id`; name, valid_until, users and groups (IDs, at most 100 each); actor `system` |
| `session.started` / `session.ended` | gateways | protocol, client, duration, bytes, reason |
| `session.terminated` | control plane (administrator) | user, reason |
| `recording.replayed` | control plane (viewer) | user, channel, recording_id |
| `recording.searched` | control plane (auditor) | q, user, asset, protocol, from, until, sessions (ADR-0122) |
| `recording.exported` | control plane (member who asked the video) | user_id, channel, recording_id, module, recording_export_id (ADR-0136) |
| `admin.recording_text.forgotten` | control plane (system) | text_lines_deleted (`recordings forget-text`, ADR-0122) |
| `session.monitor.started` / `session.monitor.ended` | control plane (watcher) | user_id (the user watched), monitor_id, reason, end_reason (ADR-0036) |
| `session.share.invited` / `control_granted` / `control_withdrawn` / `revoked` / `joined` / `left` | control plane (user, administrator or invitee) | share_id, participant_id, participant, mode, join_id, end_reason (ADR-0037) |
| `command.executed` | ssh gateway | fingerprint, text (policy-dependent), policy_result, rule_id |
| `command.blocked` | ssh gateway | fingerprint, rule_id, policy_version |
| `session.command` | control plane (reported by the ssh or db gateway) | command_id, channel, source (exec, terminal, sql), command (secrets redacted), redacted, truncated, exit_status (when known at the first report), policy_id, policy_name, policy_version, policy_action (ADR-0034), typed_by (ADR-0037), broadcast (ADR-0148) |
| `database_token.issued` / `database_token.revoked` | control plane | token_id, account_id, asset, account, protocol, expires_at (never the token) |
| `transfer.file` | control plane (reported by the ssh gateway) | transfer_id, channel, operation (download, upload, remove, rename, mkdir, rmdir, setstat, symlink, link), path, target_path, bytes, outcome (ok, failed, denied, interrupted); for a copy between two assets, copy_id (the same on both sides), copy_connection_id, copy_asset, copy_path (the other side) |
| `db.query` | db gateway | engine, operation category, statement fingerprint, duration, rows (when observable) |
| `secret.checkout` / `secret.rotated` / `secret.revoked` | control plane | account_id, secret reference version (never the value) |
| `admin.change` | control plane | resource, action, before/after hashes or redacted diff |
| `license.imported` / `license.status_changed` | control plane | license_id, edition, status (never key material) |
| `export.delivery_failed` / `export.dead_lettered` | exporter | destination, count, error class |
| `<module>.<event>` (such as `access_workflow.request.approved`) | a premium module, through the module API (ADR-0075) | module, and what the module records; the member who acted is the actor, the module otherwise |

## 6. NATS subjects

| Subject | Stream | Use |
|---|---|---|
| `bastion.audit.<org_id>.<domain>.<event>` | `AUDIT` (the operator's) | durable audit events, published by the audit export when a JetStream destination is set ([ADR-0061](../adr/0061-audit-relay-to-jetstream.md)) |
| `bastion.session.<org_id>.<session_id>.io` | `SESSION` (short retention) | live monitoring fan-out |
| `bastion.ctl.session.<session_id>.<command>` | core NATS | terminate, share, revoke |

Producers authenticate to NATS with per-component NKeys/credentials and
permissions restricted to their subjects.
