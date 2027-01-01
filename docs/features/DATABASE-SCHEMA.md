# Database schema, migrations and tenant isolation

Status: **implemented** (EP-PLAT-01; identities EP-IAM-01). Decisions: [ADR-0004](../adr/0004-tenancy-model.md).

## 1. Scope

The control plane is the only BastionOS component that talks to PostgreSQL
(gateways go through the control plane, [ADR-0005](../adr/0005-gateway-authorization.md)).
This document covers the migration mechanism, the tenancy primitives and the
database roles. Feature tables (users, assets, policies…) are added by the
features that own them, using the rules in §4.

## 2. Migrations

- Forward-only SQL files embedded in the binary:
  `services/controlplane/internal/store/migrations/NNNN_snake_case.sql`.
  Versions are contiguous from `0001`.
- `controlplane migrate` applies pending migrations, each in its own
  transaction, while holding a PostgreSQL advisory lock: concurrent runs
  (several replicas, Helm hook retries) are serialized. `--status` only
  reports. Output is JSON on stdout; logs go to stderr.
- `schema_migrations` records version, name and the SHA-256 of each file.
- `enterprise_schema_migrations` is the same ledger for an Enterprise build's own migrations (ADR-0098): applied by `controlplane migrate` after the core's, only additive, never read by a Community binary. Going back to Community keeps them and their tables.
  A checksum mismatch (a released migration edited, or a tampered database)
  stops `migrate`. A database newer than the binary also stops `migrate`.
- The control plane's readiness check `database` fails while migrations
  are pending, but **not** when the database is newer than the binary:
  during a rolling update, replicas of the previous version keep serving.
  Migrations within a minor version are therefore **expand-only** (add
  tables, nullable columns, indexes concurrently; never drop or rename in
  the same release that stops using a column).
- Where it runs: Compose service `migrate` (one-shot, before
  `controlplane`); Helm `pre-install,pre-upgrade` hook Job.

## 3. Database roles

| Role | Login | Owns | Purpose |
|---|---|---|---|
| Schema owner (e.g. `bastionos`) | yes | all tables | Runs `migrate`. Needs `CREATEROLE` the first time, unless the DBA has created `bastionos_app` beforehand |
| `bastionos_app` | **no** | nothing | Every runtime transaction runs `SET LOCAL ROLE bastionos_app`; table privileges are granted to it only. It can read `schema_migrations` (readiness checks the schema version) but never write it |
| Runtime login (e.g. `bastionos_runtime`) | yes | nothing | Used by `controlplane serve`; member of `bastionos_app` |

DBA setup for production (once, before the first install):

```sql
CREATE ROLE bastionos LOGIN PASSWORD '…' CREATEROLE;   -- schema owner
CREATE DATABASE bastionos OWNER bastionos;
CREATE ROLE bastionos_runtime LOGIN PASSWORD '…';      -- runtime
-- after the first migration (which creates bastionos_app):
GRANT bastionos_app TO bastionos_runtime;
```

Development (Compose) uses a single superuser login for both; acceptable
only because the Compose stack is not a production topology.

Connections require `sslmode=verify-full` (or `verify-ca`);
`BASTION_DATABASE_ALLOW_PLAINTEXT=true` exists for Compose only. The
password is read from `BASTION_DATABASE_PASSWORD_FILE`; a password in the
URL is rejected.

## 4. Tenant isolation

- Every tenant-scoped table has `org_id uuid NOT NULL REFERENCES organizations(id)`
  and is created followed by `SELECT bastionos_enable_tenant_rls('<table>')`,
  which enables and **forces** row-level security and adds the policy
  `tenant_isolation`: `org_id = bastionos_current_org()` for reads and writes.
- `bastionos_current_org()` reads `bastionos.org_id`, set per transaction by
  the store (`set_config(..., true)`). Unset means NULL: tenant tables return
  no row and accept no write (fail closed).
- Go API (`internal/store`):
  - `InOrg(ctx, orgID, fn)`: tenant work. The only way to read or write
    tenant tables.
  - `InSystem(ctx, fn)`: global tables (the organization registry). Tenant
    tables expose no row.
- RLS is **defence in depth** behind the repository layer, which still
  filters by organization explicitly. A login that owns the tables (the dev
  setup) can `RESET ROLE` and bypass RLS through SQL injection; the
  production runtime login owns nothing, so RLS keeps applying to it (tested).
- Schema lint (integration test): every table in `public` with an `org_id`
  column must have RLS enabled, forced and the `tenant_isolation` policy.

## 5. Schema v1

| Table | Scope | Notes |
|---|---|---|
| `schema_migrations` | global | Owned by the migrator; not granted to `bastionos_app` |
| `enterprise_schema_migrations` | global | Same as `schema_migrations`, for an Enterprise build (ADR-0098) |
| `organizations` | global | `id`, `slug` (DNS label), `display_name`, `is_system`, `status` (`active`, `disabled`), `session_watermark` (migration 0059, [SESSION-WATERMARK](SESSION-WATERMARK.md)). One system organization (`00000000-0000-0000-0000-000000000001`, slug `system`) seeded. Column grants: the application cannot create or demote the system organization, cannot rename slugs, and never deletes organizations (they are disabled so audit events keep a resolvable `org_id`) |
| `users` | global | Users are global to the installation ([ADR-0004](../adr/0004-tenancy-model.md)): one account, password and disable switch, whatever the number of organizations. `username` (lower case, unique in the installation, immutable), `display_name`, optional `email`, `status` with `disabled_at`. Never deleted: disabled. No `org_id` and no RLS: organizations see users only through `org_members`. Links to identity providers (LDAP, OIDC, SAML) come with EP-IAM-04/05/09 in a table keyed by provider; accounts are never linked by name or e-mail |
| `user_preferences` | global | One row per user who changed a preference ([WEB-CONSOLE](WEB-CONSOLE.md)): `ui_theme`, `terminal_theme`, `locale`. Values listed in code; the database checks the format only. Not audited |
| `org_members` | tenant | `(org_id, user_id)`: the organizations a user belongs to. Removing a user from an organization deletes their group memberships there and keeps the user. A second, SELECT-only policy `member_lookup` lets `bastionos_user_organizations(user)` list one user's organizations before any organization is selected (after login); it returns identifiers of active organizations only (the other cross-tenant read is `user_lookup` on `directory_users`). `external` (migration 0042, [ADR-0043](../adr/0043-access-relay.md)): the member may sign in through the organization's external access portals and holds no role; the only column the application may update |
| `local_credentials` | global | One Argon2id hash (PHC string) per user with a local password, failure counter (for the record) and `locked_until` (no longer set since 2026-12-10, ignored) ([LOCAL-AUTHENTICATION](LOCAL-AUTHENTICATION.md)). Never deleted by the application |
| `external_lockouts` | global | Wrong second-factor codes of a user with no local credential (a directory user), counted for the record; `locked_until` is no longer set since 2026-12-10 and ignored ([ADR-0030](../adr/0030-directory-login.md)). Reset by a completed second factor |
| `sessions` | global | Browser sessions: SHA-256 of the token (never the token), CSRF token, idle and absolute expiry, `revoked_at`, client address and user agent. Revoked, never deleted by the application; a retention job will purge old rows. `mfa_at`: when the second factor was checked (NULL for a session opened with a password alone). `second_factor`: how it was checked (`totp`, `recovery_code`, `webauthn`, `provider`, or `terminal` for a code typed in an SSH client; migration 0052, [ADR-0062](../adr/0062-security-key-required-for-administrators.md)). `relay_id`: the external access portal the session was opened through (migration 0044, [ADR-0043](../adr/0043-access-relay.md)); only the SSH gateway accepts such a session |
| `api_tokens` | global | API tokens of users (migration 0101, [ADR-0141](../adr/0141-api-tokens.md)): SHA-256 of the token (never the token), `prefix` (8 characters shown), `name`, `preset` and the resolved `permissions` (empty for `full`), optional `only_org_id`, required `expires_at`, `created_address`, last use (time and address, written at most once a minute), `revoked_at` and `revoked_by`. Revoked, never deleted by the application; a new password of the user revokes them |
| `user_totp` | global | One authenticator app per user: sealed seed (`local:v1:` with the local key, or `vault:v` with Transit, never the seed; widened in 0019), `confirmed_at` (NULL while enrolling), `last_step` (replay protection) ([MFA](MFA.md)) |
| `user_recovery_codes` | global | SHA-256 of single-use recovery codes, `used_at` |
| `user_webauthn_credentials` | global | Security keys and passkeys ([ADR-0056](../adr/0056-security-keys-and-passkeys.md), migration 0048): owner, name, `credential_id` (unique in the installation), `credential` (the verified record as JSON: public key, flags, signature counter; no attestation), `created_at`, `last_used_at`. At most ten per user, checked in code under the user's row lock. Deleted with the user's TOTP |
| `user_ssh_keys` | global | SSH public keys users sign in to the SSH gateway with ([ADR-0161](../adr/0161-ssh-keys-and-terminal-menu.md), migration 0109): owner, `name`, `public_key`, SHA-256 `fingerprint` (unique per user), last use and its address. At most twenty per user, checked in code. Deleted when removed, when the password is set again and when the user is disabled; the audit keeps the fingerprint |
| `webauthn_challenges` | global | The pending WebAuthn ceremony of a browser session (migration 0048): `kind` (`register`, `login`), the library's session data, `expires_at` (five minutes). One per session, cascade on session deletion, deleted when used |
| `role_bindings` | tenant | Built-in role (`org_admin`, `org_auditor`, and the roles by function of ADR-0044), or from migration 0039 a custom role (`custom_role_id`, RESTRICT), exactly one of the two, granted to a member (`user_id`) or a group (`group_id`) of the organization, exactly one ([ADR-0020](../adr/0020-administrative-rbac.md)). Composite foreign keys to `org_members` (cascade on removal) and `groups`; unique per role and subject |
| `custom_roles` | tenant | Roles an organization defines ([ADR-0045](../adr/0045-custom-roles.md), migration 0039): name (unique per organization, case ignored), description, `permissions` (1 to 64 names, checked in code against the assignable ones and filtered again at evaluation). At most 200 per organization, checked in code under a lock |
| `supervision_links` | tenant | Who oversees whom ([ADR-0069](../adr/0069-supervision-scopes.md), migration 0057): a supervisor (`supervisor_user_id` or `supervisor_group_id`, exactly one) and a target (`user_id`, `group_id` or `whole_org`, exactly one), never itself; unique per supervisor and target. Composite foreign keys to `org_members` (cascade on removal) and `groups`. Links chain; the scope is computed by a recursive query. At most 20,000 per organization, checked in code. Insert and delete only |
| `audit_events` | tenant | Audit envelopes as stored bytes, per-organization hash chain `(org_id, seq)` with SHA-256 `hash`; append-only for the application ([ADR-0021](../adr/0021-audit-event-store.md)) |
| `idempotency_records` | global | `Idempotency-Key` replay records: user, operation, key, SHA-256 of the request, recorded status, body and `Location`; 24 h |
| `groups` | tenant | `name` (unique per organization, ignoring case), `description`, `status`. Never deleted: disabled; a disabled group keeps its members but grants nothing. Directory groups are mapped onto groups (EP-IAM-06), not imported as groups |
| `group_members` | tenant | `(org_id, group_id, user_id, source)` with `source` `manual`, `directory`, `sso` or `scim`. Composite foreign keys to `groups (org_id, id)` and `org_members (org_id, user_id)`: a user can only join groups of organizations they belong to, and a membership cannot cross organizations even if RLS were bypassed. Manual and directory grants are separate rows, so a directory sync never removes an administrator's grant |
| `nodes` | tenant | Asset tree ([INVENTORY](INVENTORY.md)): `parent_id` (composite foreign key, `RESTRICT`), `name` unique among siblings ignoring case. Deleted only when empty |
| `assets` | tenant | `name` (unique per organization ignoring case), canonical `address`, `platform` (defined in code), optional `node_id`, `status`. `ssh_host_key`: the SSH host key trusted on first use ([SSH-GATEWAY](SSH-GATEWAY.md)). `client_ca_sha256`: the fingerprint of the asset's client certificate authority as last audited (migration 0072, [ADR-0091](../adr/0091-one-authority-per-database.md)). Deleted with its accounts, whatever its history (migration 0114) |
| `deleted_assets`, `deleted_accounts` | tenant | What the history shows of a deleted asset and its accounts (migration 0114, [ADR-0164](../adr/0164-deleting-an-asset-and-its-history.md)): names, address, platform, `history` (`kept`, `erasing`, `erased`), who deleted it, what the erasure removed. The views `history_assets` and `history_accounts` add the live ones. `erased_connections`: the IDs of the connections erased. Never deleted |
| `asset_deletion_requests` | tenant | Deletions asked for ([ADR-0165](../adr/0165-asset-deletions-are-approved.md), migration 0116): the asset and its name, who asked, `reason`, `history` (`keep`, `erase`), `status` (`pending`, `approved`, `denied`, `cancelled`), who decided and when. One pending request per asset (unique index). Never deleted |
| `asset_protocols` | tenant | `(org_id, asset_id, protocol)` with `port`; replaced as a whole on update |
| `access_policies` | tenant | Access policies ([ACCESS-POLICIES](ACCESS-POLICIES.md)): `name` (unique per organization ignoring case), `effect` (`allow`, `deny`), `status`, `protocols`, `source_cidrs` (`cidr[]`), `valid_from`/`valid_until`, `time_zone`, `schedule` (JSON array checked in code), `actions` (`connect`, `download`, `export`, `upload`; at least one, ADR-0024; `export` from migration 0073, ADR-0093). Deleted with their subjects and targets |
| `access_policy_subjects` | tenant | One user (composite foreign key to `org_members`, cascade on removal) or group per row |
| `access_policy_targets` | tenant | One node (`RESTRICT`: a node named by a policy cannot be deleted), asset or account per row |
| `accounts` | tenant | Identity on one asset: `username` (unique per asset, exact, immutable), `credential_type`, `privileged`, `status`, `secret_ref` (`orgs/<org>/accounts/<id>@<version>` in the KV v2 mount) and `secret_updated_at`, set together, written only by the secrets service (EP-SEC-02). Deleted only while no connection and no access policy refers to it (0020); otherwise disabled |
| `connections` | tenant | Connections allowed through a gateway ([SSH-GATEWAY](SSH-GATEWAY.md)): user, asset, account, protocol, gateway identity, client address, matched policies, granted `actions`, `status` (`authorized`, `active`, `closed`, `failed`) with `reason`, authorization, expiry, start and end times; `last_seen_at` (gateway heartbeat); `terminate_requested_at`, `terminated_by`, `terminate_reason` (an administrator's termination, set together, EP-SSH-05); `gateway_instance` and `gateway_peer`, the replica that holds it and its `https://` peer URL (migration 0034, [ADR-0038](../adr/0038-view-relay-between-gateways.md)); `jump_account_id`, the zone's jump account it went through (migration 0035, [ADR-0040](../adr/0040-zones-and-jump-hosts.md)); `connector_id`, the site gateway it went through (migration 0037, [ADR-0042](../adr/0042-site-connectors.md)); `relay_id`, the external access portal it came through (migration 0044, [ADR-0043](../adr/0043-access-relay.md)). Refused requests are only audited. No foreign key to `assets` and `accounts` (triggers, migration 0114). Deleted only by `bastionos_erase_connections`, for a deleted asset whose history is erased |
| `connection_monitors` | tenant | Live views ([LIVE-MONITORING](LIVE-MONITORING.md), migration 0032): connection (composite foreign key), watcher and their console session, reason, `token_hash` (SHA-256 of the ticket's random part, unique), client address, creation and expiry (30 s), `started_at` and `gateway` (set once, at redemption), `ended_at` and `end_reason` (set once). Insert and select; update of those four columns only |
| `connection_shares`, `connection_share_joins` | tenant | Session sharing ([SESSION-SHARING](SESSION-SHARING.md), migration 0033): an invitation's connection (composite foreign key), its user (`owner_id`), the invitee (`user_id`, never the owner), `mode` (`observe`, `control`), creation and expiry, `revoked_at` and `revoked_by` (set together); one invitation in force per invitee and connection (partial unique index). A join: the invitation, the invitee's console session, the ticket's `token_hash` (unique), client address, creation and expiry (30 s), `started_at` and `gateway` (set once), `ended_at` and `end_reason` (set once). Insert and select; update of `mode`, `revoked_at`, `revoked_by` and of the join's four columns only |
| `recordings` | tenant | One row per recorded session channel ([SSH-RECORDINGS](SSH-RECORDINGS.md)): `connection_id` (composite foreign key), `channel` (unique per connection), `status` (`stored`, `failed`), `object_key`, Transit ciphertext of the data key (never the key), `size_bytes`, `sha256` of the object, start and end times. `storage_id` (null: the installation's own storage; otherwise a row of `recording_storages`), `copy_left` and `copy_left_in` (a former copy a move could not delete, and where), `purge_requested_at` (retention asked the control plane to purge it). Insert and select only, the moves and purges through functions (migration 0117); rows go with their connection when a history is erased (ADR-0164) |
| `recording_storages` | installation | S3 buckets chosen in the console for the recordings ([ADR-0166](../adr/0166-recording-storage-from-the-console.md), migration 0117): endpoint, region, bucket, prefix (unique together), `path_style`, `ca_pem`, `access_key`, `secret_ciphertext` (sealed by OpenBao Transit), `can_delete`, `revision`. Never deleted: recordings name them |
| `recording_storage_settings` | installation | One row: the storage of new recordings (`active`, null for the installation's own), who changed it and when, and the state of the move of the others |
| `recording_text` | tenant | Text lines of a terminal recording, for search ([RECORDING-SEARCH](RECORDING-SEARCH.md), migration 0091): `recording_id` (composite foreign key), `line` (1 to 50,000), `at_ms` (offset in the recording), `text` (1 to 2,000 characters, secrets redacted); trigram index `recording_text_trgm` when `pg_trgm` could be created. Insert and select; deleted only by the schema owner (retention, `recordings forget-text`) |
| `recording_text_state` | tenant | Whether a recording's text is `indexing` (a claim), `indexed`, `skipped` (no text) or `failed`, with `lines`, `truncated`, `claimed_at`, `indexed_at` (migration 0091). Insert, select and update of those columns |
| `commands` | tenant | One row per command observed by the gateway ([SSH-COMMANDS](SSH-COMMANDS.md)): `id` chosen by the gateway (a retried report is stored once), `connection_id` (composite foreign key), `channel`, `source` (`exec`, `terminal`, `sql` from migration 0029, `redis` from migration 0050, `mongodb` from migration 0054), `command` (up to 4,096 bytes, secrets redacted), `redacted`, `truncated`, `exit_status` and `ended_at` (an `exec` command, set once), start and recording times; `policy_id`, `policy_name`, `policy_version`, `policy_action` of the command policy that matched (migration 0030; a refused command has no exit status); `typed_by`, the invitees whose keys reached a terminal line (migration 0033, 1 to 16 user IDs, [SESSION-SHARING](SESSION-SHARING.md)); index `commands_history` on start time for the organization’s history (migration 0041). Insert and select; update of `exit_status` and `ended_at` only |
| `zones` | tenant | Zones ([INVENTORY](INVENTORY.md) §8, migration 0035): name (unique per organization, case ignored), description, `jump_account_id` (RESTRICT) or, from migration 0037, `connector_id` (RESTRICT), exactly one of the two (`zones_one_way`); `assets.zone_id` puts an asset in one (RESTRICT). One hop only, checked in code under locks |
| `connectors` | tenant | Site gateways ([INVENTORY](INVENTORY.md) §9, migration 0037): name (unique per organization, case ignored), description, `status` (`active`, `disabled`), `token_hash` (SHA-256 of the token, unique; never the token), `token_version` (goes up with each new token), `host_key` (trusted on first use, cleared by an administrator), `seen_at`, `seen_instance`, `seen_address` (what a gateway last reported). Insert of the identity columns; update of the others; deleted only while no zone and no connection refers to it |
| `relays` | tenant | External access portals ([ADR-0043](../adr/0043-access-relay.md), migration 0040): name (unique per organization, case ignored), description, `status` (`active`, `disabled`), `address` (`host:port` of the link listener), `host_key` (SHA-256 fingerprint of the relay's key, the only one the entry accepts), `key_mismatch_at` (an entry last met another key; cleared by a new address or key); `public_name`, the host name (optional port) external users reach the relay by, where an identity provider sends the browser back (migration 0045). `host_key` is unique across the installation (migration 0045). No secret. Insert of the identity columns; update of the others. A second, SELECT-only policy `relay_lookup` lets `bastionos_relay_org(relay)` return the organization of one active relay of an active organization at sign-in, before any organization is selected (migration 0044) |
| `relay_links` | tenant | The links each relay entry replica reported (migration 0039): relay, `instance`, `seen_at`, `connections`. State, not history: a replica's row goes when it no longer holds the link; deleted with the relay |
| `panic_freezes` | tenant | Targeted freezes of panic mode ([ADR-0046](../adr/0046-panic-mode-implementation.md), migration 0043): `scope` (`organization`, `user`, `asset`) with `user_id` or `asset_id`, `reason`, who and when; `lifted_at`, `lifted_by`, `lift_reason` once lifted. Partial index on the active ones of each organization. Insert; update of the lift columns only |
| `panic_installation_freezes` | global | Full freezes (migration 0043): `reason`, who and when, `lifted_at`, `lift_method` (`quorum`, `break_glass`), `lift_reason`. At most one active (unique partial index). Insert; update of the lift columns only |
| `installation_settings` | global | Installation settings (migration 0053, ADR-0047), one row: `gateway_loss_limit_seconds` (NULL: each gateway's own setting; 0: never; 30 to 86 400), `openbao_seal_allowed`, who and when. Update only |
| `radius_settings` | global | RADIUS as the second factor (migration 0077, ADR-0102), one row: `enabled`, up to three `servers` (host:port), the sealed `secret_ciphertext`, `nas_identifier`, `timeout_seconds` (1 to 30), `user_attribute` (`username` or `email`), who and when; on only with a server and a secret. Update only; `sessions.second_factor` takes `radius` |
| `sign_in_rules` | global | Sign-in rules (migration 0098, ADR-0137): `name` (unique regardless of case), `status`, `priority` (1 to 1000), `all_users` or `users` and `groups`, `clients` (`console`, `ssh`), `source_cidrs`, `time_zone` and `schedule`, `action` (`allow`, `deny`, `review`), `reviewers` and `review_minutes` for a review, `version` |
| `sign_in_reviews` | global | Sign-ins held by a review rule (migration 0098): the user, the rule's id, name and reviewers as they were, client, address, user agent, method, `status` (`pending`, `approved`, `denied`, `expired`), `expires_at`, who decided (never the user) and the comment. `sessions.sign_in_review_id` links the held session |
| `connection_reviews` | tenant | Connections to assets waiting for a confirmation (migration 0099, ADR-0138): user, console session, account, protocol, address, the policies and reviewers as they were, `status`, `expires_at`, who decided (never the user), comment, `used_at` once it opened its connection. `access_policies` gains `confirm_users`, `confirm_groups`, `confirm_minutes`; `terminal_tickets`, `launch_codes` and `database_tokens` gain `confirmed` |
| `scim_tokens` | tenant | SCIM bearer token of an identity provider (migration 0079, ADR-0103): `provider_id` primary key, the SHA-256 `token_hash`, who made it and when, `last_used_at` |
| `scim_users` | tenant | Users a provider created by SCIM: `(org_id, provider_id, user_id)`, the provider's `external_id`; a user belongs to one provider at most |
| `scim_groups` | tenant | Groups a provider created by SCIM: `(org_id, provider_id, group_id)`, the provider's `external_id`; their SCIM members are `group_members` rows of source `scim` |
| `panic_quorum`, `panic_holders`, `panic_proposals`, `panic_presentations` | global | The lift quorum (migration 0043): one row per generation with its `threshold`; its holders, each with the SHA-256 of the key they generated (never the key); a change of holders waiting for the current quorum (at most one open); which holders presented a valid key for a lift or a change in progress (never the key) |
| `command_policies`, `command_policy_subjects`, `command_policy_targets` | tenant | Command policies ([COMMAND-POLICIES](COMMAND-POLICIES.md), migration 0030): priority, action, match, patterns, protocols, version; subjects (users, groups) and targets (nodes RESTRICT, assets, accounts) through composite foreign keys, none meaning everyone or every account. Subjects and targets are replaced as a whole on change |
| `adhoc_runs`, `adhoc_run_targets` | tenant | Ad hoc commands ([ADHOC-COMMANDS](ADHOC-COMMANDS.md), migration 0031): a run's user, console session, command as given and as shown (secrets redacted), creation time; each target's position, account (composite foreign key, cascade), asset and account names, refusal (`access_denied`, `action_not_allowed`, `command_policy` with the policy's name) claim (`claimed_at`, the first ticket redeemed) and connection. Insert and select; update of `claimed_at`, `connection_id` and `refused` only |
| `account_rotations` | tenant | Password rotations ([PASSWORD-ROTATION](PASSWORD-ROTATION.md), migration 0058): account (composite foreign key, cascade), requester, status (`pending`, `running`, `succeeded`, `failed`, `uncertain`, `superseded`), the OpenBao version written for the new password, the connection that made it, reason, times, who resolved it. One open (pending, running, uncertain) per account. Insert and select; update of status, connection, reason, times and resolver only. `terminal_tickets.rotation_id` names the rotation of a ticket of mode `rotate` |
| `terminal_tickets` | tenant | Web terminal tickets ([SSH-WEB-TERMINAL](SSH-WEB-TERMINAL.md)): `token_hash` (SHA-256 of the random part, primary key), `session_id`, `user_id`, `account_id` (composite foreign key), `client_address`, `mode` (`ssh` or `sftp`, migration 0024; `exec` with `adhoc_run_id`, migration 0031; `rdp`, `vnc`, `rotate`; `sql` for the SQL workbench, migration 0061, [SQL-WORKBENCH](SQL-WORKBENCH.md)), creation and expiry (30 s), `used_at` (set once, on redemption). Insert, select, delete (expired for more than an hour, as new tickets are issued); update of `used_at` only |
| `database_tokens` | tenant | Connection tokens of database clients ([ADR-0032](../adr/0032-postgresql-gateway.md)): `id`, `token_hash` (SHA-256 of the random part, unique), `user_id`, `account_id` (composite foreign key), creation and expiry (1 to 24 hours), `revoked_at`, `last_used_at`. Insert, select, delete (expired or revoked for more than a day, as new tokens are issued); update of `revoked_at` and `last_used_at` only |
| `installation_license` | global | One row ([LICENSE-VERIFICATION](LICENSE-VERIFICATION.md) §6): `installation_id` (random, created by the migration, what a license may be bound to), `license` and `registry` (the documents as imported, exact bytes, 64 KiB at most), `registry_version` (highest accepted; a trigger refuses any decrease), `imported_at`/`imported_by`, `seat_overage_since`, `asset_overage_since` and `clock_seen_at` (migration 0075, [ADR-0098](../adr/0098-community-core-and-enterprise-build.md)). Select; update of the license columns only. `license_id` (migration 0110) names its row of `license_contacts` |
| `license_contacts` | global | The daily contact of each license that had one ([ADR-0162](../adr/0162-daily-contact-and-automatic-revocation.md), migration 0110): the last signed status received (`answer`) and the last signed grace `extension` (exact bytes, verified on every read); `replaced_at` (migration 0111), the start of the license imported here that replaces it. Select, insert, update of these three columns; never deleted, so that importing a license again does not lift a revocation |
| `file_transfers` | tenant | One row per SFTP file operation ([SSH-FILE-TRANSFERS](SSH-FILE-TRANSFERS.md)): `id` chosen by the gateway (a retried report is stored once), `connection_id` (composite foreign key), `channel`, `operation`, `path`, `target_path`, `bytes`, `outcome` (`ok`, `failed`, `denied`, `interrupted`, `started`), start, end and recording times. Operation `export`: a download from the SQL workbench, reported by the database gateway with its `sha256` (migration 0073, [ADR-0093](../adr/0093-workbench-exports.md)). An SFTP operation is inserted `started` before it reaches the target, and its end sets `outcome`, `bytes` and `ended_at` of that row, once (migration 0074, [ADR-0097](../adr/0097-recorded-before-the-target.md)); otherwise insert and select only |
| `directories` | tenant | LDAP and Active Directory directories of an organization ([ADR-0029](../adr/0029-directory-sync.md)): URL (TLS required by constraint), up to four `fallback_urls` in the same TLS mode (migration 0076), optional CA, bind DN and the OpenBao reference of its password (`bind_secret_ref`), base DNs, filters, attribute names, schedule, status, last run, success and error. Deleted only while it never ran |
| `directory_users` | tenant | Link of a user to a directory by immutable identifier (`external_id`), with the DN, `disabled_by_sync` and `sync_disabled_at` (the `users.disabled_at` the sync wrote: the sync enables the user again only while the two are equal, so an administrator's deactivation holds, migration 0086); `UNIQUE (user_id)`: one directory per user. A SELECT-only policy `user_lookup` lets `bastionos_user_directory(user)` find one user's link at login, before any organization is selected ([ADR-0030](../adr/0030-directory-login.md)) |
| `directory_groups` | tenant | Directory groups in scope, linked to a BastionOS group (one each at most); `present` false once out of scope |
| `directory_syncs` | tenant | One row per run, dry or real: trigger, status, counts, the first 200 conflicts, error code |
| `identity_providers` | tenant | OpenID Connect providers of an organization ([ADR-0031](../adr/0031-oidc-single-sign-on.md)): issuer (https, or http on loopback), client ID, OpenBao reference of the client secret (`client_secret_ref`, empty for a public client), scopes, claim names, `create_users`, `mfa` (`provider` or `local`), `show_on_login`, `through_relays` (offered through the organization's external access portals, off by default, migration 0045, [ADR-0043](../adr/0043-access-relay.md)), status. `protocol` `oidc` or `saml` (migration 0049, [ADR-0058](../adr/0058-saml-single-sign-on.md)): a SAML provider keeps its metadata in `idp_metadata` (required for SAML, absent otherwise), its entity ID in `issuer` and BastionOS' entity ID in `client_id`, has no client secret and is never offered through relays; its claim names may be URIs. A SELECT-only policy `sso_lookup` lets `bastionos_sso_provider(id)` and `bastionos_login_providers()` read one provider, or those the login page offers, before any organization is selected |
| `sso_identities` | tenant | Link of a user to a provider by subject: primary key `(org_id, provider_id, subject)`, `UNIQUE (user_id)`. Insert and select; update of `last_login_at` only. A SELECT-only policy `user_lookup` lets `bastionos_user_sso(user)` tell at password login that a user has none, and `bastionos_user_sso_login(user)` (migration 0109) whether their provider is active and when they last used it, at sign-in with an SSH key |
| `sso_group_mappings` | tenant | Provider group value to BastionOS group, `(org_id, provider_id, value)`; deleted with the provider or the group |
| (function) `bastionos_user_owner(user)` | — | The organization of the user's directory or identity provider, or NULL, through the SELECT-only `user_lookup` policies: where the copy of a login event goes (migration 0028) |
| `audit_destinations` | global | Audit export destinations ([ADR-0050](../adr/0050-audit-export.md), migration 0046): name (unique, case ignored), `kind` (`loki`, `elasticsearch`, `opensearch`, `syslog`), `endpoint`, `source_org` (NULL: every organization), `categories`, `auth`, `username`, `secret_ref` (OpenBao), `tenant`, `index_name`, `ca_pem`, `status`, `start_at`; mutual TLS: `client_cert_pem` (the chain presented) and `client_key_ref` (its key in OpenBao), migration 0055; delivery lease (`lease_owner`, `lease_until`) and health (`last_delivery_at`, `last_error`, `last_error_at`, `failing_since`, `delivered`, `backlog`). Installation table, read and written in the system scope |
| `audit_export_cursors` | global | Per destination and source organization, the sequence number of the last audit event delivered; deleted with the destination |
| `audit_checkpoints` | tenant | Signed checkpoints of the audit chain (ADR-0054): sequence number and hash of the head, time, key version and Ed25519 signature; append-only for the application |
| `sso_logins` | global | Logins in progress: SHA-256 of the state (primary key) and of the browser binding, nonce, PKCE verifier, return path, expiry (10 minutes); a SAML login keeps its AuthnRequest ID in `nonce`, has an empty verifier, and holds the response posted by the identity provider in `saml_response` until the browser reaches the callback (migration 0049); `relay_id`, the external access portal the login started through, through which alone it finishes (migration 0045). Deleted when used, whatever the outcome, and when expired |

Identifiers are UUIDv7 (time-ordered), so lists use keyset pagination on
`id` and follow creation order. The repository is
`services/controlplane/internal/iam`; it maps database errors to
`ErrNotFound`, `ErrConflict` and `ErrInvalid` and never returns database
messages, which can quote submitted values.

## 6. Acceptance criteria and tests

| Criterion | Test |
|---|---|
| Migrations apply once, concurrently safe | `TestMigrateIsIdempotentAndSerialized` |
| Edited or unknown migrations are detected; old binaries stay ready on a newer schema | `TestMigrateDetectsTamperingAndNewerSchema` |
| Cross-organization reads, inserts, updates and deletes are impossible; unscoped transactions see no tenant row; RLS cannot be switched off from the app role | `TestRowLevelSecurityIsolatesOrganizations` |
| System organization and organization guardrails | `TestOrganizationsGuardrails` |
| Every tenant table is protected | `TestEveryTenantTableIsProtected` |
| Production topology: RLS holds for the runtime login even after `RESET ROLE` | `TestDedicatedRuntimeLogin` |
| No password in URL, TLS required outside dev | `TestLoadConfig` |
| Users, groups, memberships: validation, uniqueness, disable/enable, idempotent grants, per-source revocation | `iam.TestUsers`, `iam.TestGroupsAndMemberships` |
| One user can belong to several organizations; each sees it only through membership; removal from one keeps the user and cascades to its groups there | `iam.TestUserInSeveralOrganizations` |
| Nothing of one organization can be read, changed or referenced from another | `iam.TestOrganizationIsolation` |
| The application role cannot delete users or groups, change usernames, move rows between organizations, or write through the lookup policy; other policies than `tenant_isolation` are SELECT-only | `iam.TestApplicationGrants`, `TestEveryTenantTableIsProtected` |
| Only active groups of an active user count for authorization | `iam.TestGroupsAndMemberships` |
| Keyset pagination returns every row once, in creation order | `iam.TestPagination` |

Integration tests run in CI against `postgres:17` (`BASTION_TEST_DATABASE_URL`).
Packages other than `store` get a migrated throwaway database from
`store/storetest.Migrated`.
