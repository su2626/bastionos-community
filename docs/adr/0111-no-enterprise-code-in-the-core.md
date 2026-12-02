# ADR-0111: No Enterprise code in the core before it is opened

- Status: Accepted (2026-11-29)
- Date: 2026-11-29
- Builds on: [ADR-0098](0098-community-core-and-enterprise-build.md)
  (Community core and Enterprise build)

## Context

The product owner wants to publish the core (`bastionos`, the Community
edition) with its source available (Business Source License 1.1, decided
on 2026-11-29 in place of the AGPLv3 first considered), and asked on 2026-11-29 that nobody can obtain
the Enterprise editions for free from it. ADR-0098 moved the sending of SMS
alerts and the console's branding to `bastionos-premium/enterprise`, but
left most Enterprise functions in the core behind the edition gate
(`EDITION_REQUIRED`). In a public core, a gate is one `if` that a fork
deletes: the implementation would be free.

## Decision

### 1. What leaves the core

The implementation of each Enterprise function moves to
`bastionos-premium/enterprise/<service>`, built against the core into the
Enterprise images (ADR-0098 §4). The core keeps, for each, only what its API
speaks and what keeps an installation working after it goes back to
Community: types, an interface implemented by the Enterprise build, and the
tables (migrations are never removed).

| Function | Moved to `bastionos-premium/enterprise/` (`controlplane/` unless named) | Stays in the core, and why |
|---|---|---|
| Single sign-on, OIDC and SAML (Basic) | `sso`: discovery, PKCE flow, ID token checks, SAML requests and assertion checks, provider store, user provisioning, group alignment | `internal/sso`: types, `sso.Service`; the login refuses a local password to an identity provider's user only when a Service is present |
| SCIM provisioning (Basic) | `scim`: the SCIM 2.0 endpoints (`/api/v1/scim/v2`), token store, Users and Groups | `internal/scim`: `TokenStatus`, `scim.Tokens` |
| RADIUS second factor (Basic) | `radius`: the RADIUS client (RFC 2865, Message-Authenticator of RFC 3579) | `internal/radius`: the settings and their sealed secret, `Store.Send` set by the Enterprise build. **Settings turned on stay asked in Community**: every code is refused as unavailable until an administrator turns RADIUS off, so a password alone never opens a session (ADR-0102) |
| Audit export to a SIEM (Basic) | `auditexport`: Loki, Elasticsearch, OpenSearch, Syslog, JetStream senders, delivery loop, client certificates | `internal/auditexport`: types, `auditexport.Service`, the audit schemas of the exporter. The audit chain, its checkpoints and its local search are the core's |
| Custom roles (Basic) | `customroles`: defining and changing a role | `internal/authz`: roles that exist keep their bindings and permissions, can be listed, bound and deleted (ADR-0098 §2) |
| Supervisors (Standard) | `supervision`: creating supervision links | `internal/authz`: the scopes links give (a restriction, not a function), listing and removing links |
| SMS alerts, branding (ADR-0098) | already moved | — |
| Remote gateways and relay portal (Basic) | the programs `site-connector`, `access-relay` and `relay-entry` (whole modules, `enterprise/<service>`), and in `enterprise/ssh-gateway/` the links of site connectors (`connectors`) and the relay entry's listener (`entry`) | `services/ssh-gateway/internal/ext` (the gateway's extension point); in `proxy`, `ConnectorDialer` and the routing of a grant through its zone's connector, `Server.ServeRelayed` and the relay restriction (a restriction, not a function); in the control plane, the inventory of connectors and relays, which the Community build lists and deletes but does not declare or change (`api.Server.RemoteGateways`); `libs/go/platform/sitelink` and `relaylink`, the wire formats |
| Oracle Database and SQL Server (Basic) | in `enterprise/db-gateway/`: the SQL Server protocol server (`mssql`), the Oracle thin clients' protocol server (`oracle`), and the SQL workbench's Oracle client on go-ora (`oracledriver`) | `services/db-gateway/internal/ext` (the database gateway's extension point); in `dbcore`, the protocols' names, their statement reading and their command policy dialects; in the SQL workbench, its SQL Server session over the gateway's pipe and its export dialect (a client of the gateway's own listener, no protocol server), and the Oracle session's frame behind `workbench.OracleDriver` (tickets, policies, records, heartbeats); `libs/go/platform/o5logon` |


The Enterprise images are those of the Enterprise archive:
`controlplane-enterprise`, `ssh-gateway-enterprise`, `db-gateway-enterprise`,
`relay-entry-enterprise`,
`site-connector-enterprise` and `access-relay-enterprise`.
`bastionos upgrade --edition enterprise` loads them and names each in
`BASTION_ENTERPRISE_<SERVICE>_IMAGE`; a site's connector or relay host loads
the archive with `docker load` (`deploy/connector`, `deploy/relay`). The
deployment files stay in the core: they describe how the Enterprise images
run, and hold no implementation.

### 2. A Community build refuses what it does not hold

`api.Server.built(feature)` tells whether the build holds a feature's
implementation. The edition gate refuses a change to a feature that is not
built with `EDITION_REQUIRED`, whatever the license says: a license opens a
function, the build must also hold it. The problem's detail then says that
the build is Community and names `bastionos upgrade --edition enterprise`.
Reads answer as for an installation that never configured the function
(empty lists, not found): nothing errors in Community.

Live monitoring (monitor tickets) is refused in the Community build, as
supervisors are: both are the `supervision` feature.

### 3. What a fork can still do, and what it cannot

The license of the core lets anyone read it, change it and run it in
production; it forbids offering a competing product or service, until
each version's Change Date, after which that version is under the Change
License. What a fork gets is Community: to offer an Enterprise function it
must write it. Some limits of
Community are checks on the core's own capabilities (one organization, one
node, recording retention, live monitoring through the gateways' live
view, shared with session sharing): a fork can remove those checks, as with
any open-core product; they are not Enterprise code.

What no fork can do is make an official BastionOS image open an Enterprise
function: licenses are signed by the root kept offline (`root-2026`,
ADR-0081), the release images refuse the development root (CI checks the
binaries), and the Enterprise images are private (signed archives, ADR-0098
§4). The license grants no right to the trademark.

### 4. Tests

The tests of the moved functions move with them, with a copy of the core's
API test harness (`enterprise/controlplane/servicetests`). The core tests
that need a custom role or a supervision link store one as the Enterprise
build would (`enterprise_fixtures_test.go`), so that what exists keeps
being tested in Community; the SSH gateway's tests route a grant through a
stand-in for the links of a connector. The end-to-end test checks,
against a Community stack, that live monitoring, the audit export and
site connectors are refused; `BASTION_E2E_ENTERPRISE_BUILD=1` runs those
steps, and those of site connectors and access relays, against an
Enterprise stack.

## Consequences

- The core no longer contains an OIDC/SAML client, a SCIM server, a RADIUS
  client, SIEM senders, a site connector, an access relay or a relay
  entry. Its dependencies `go-oidc`, `oauth2`, `gosaml2` and `goxmldsig`
  are only the Enterprise build's.
- The SSH gateway gains an extension point (`internal/ext`,
  `service.SetupWith`); in Community, `BASTION_SSH_ENTRY_ADDR` and
  `BASTION_SSH_CONNECTOR_ADDR` are ignored with a warning. The database
  gateway gains one too; in Community, `BASTION_DB_SQLSERVER_ADDR` and
  `BASTION_DB_ORACLE_ADDR` are ignored with a warning, the SQL workbench
  offers neither, and the core no longer depends on go-ora. The air-gapped
  bundle holds the Community images only.
- `ext.Host` gains `PublicURL`; `service.ExternalPassword` is exported for
  the Enterprise build's tests.
- A Community image with an Enterprise license answers `EDITION_REQUIRED`
  for the Enterprise functions and keeps everything that exists readable;
  `bastionos upgrade --edition enterprise` installs the Enterprise images.
