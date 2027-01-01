# Third-party licence review

Status: **engineering pre-review, not legal advice**. Every entry must be
confirmed by legal counsel before the first commercial release. Licence data
reflects the projects' published licences as understood on 2026-11-17 and
must be re-verified at each version upgrade (automated licence scanning is
part of CI).

## 1. Policy

| Category | Licences | Use in BastionOS |
|---|---|---|
| Allowed | MIT, BSD-2/3-Clause, Apache-2.0, ISC, Zlib, PostgreSQL, Unicode, CC0 | Libraries and bundled components; keep NOTICE/attribution files |
| Allowed with care | MPL-2.0 | Use unmodified; modifications to MPL files must be published as MPL |
| Review required | LGPL-2.1/3.0 | Only as separate processes or dynamically linked; not in static Go binaries |
| Separate service only | AGPL-3.0, GPL-2.0/3.0 | Never linked into our binaries, although the core is itself AGPL-3.0 (ADR-0118): the Enterprise build links the core under a commercial license, which third-party GPL/AGPL code would forbid; only as an unmodified, separately deployed, customer-chosen service, after legal review |
| Forbidden | SSPL, BUSL/BSL, RSAL, Commons Clause, "non-commercial" licences | Not used without a commercial agreement |

JumpServer and its components (KoKo, Lion, Chen, Magnus…) are GPL-3.0:
**no code reuse, no source review for implementation**. Parity work uses
public documentation only.

## 2. Platform components (deployed alongside BastionOS)

| Component | Licence | Bundled in Compose/Helm? | Assessment |
|---|---|---|---|
| PostgreSQL | PostgreSQL License | Dev Compose; Helm optional dependency | Allowed |
| CloudNativePG operator (optional HA) | Apache-2.0 | Documented, not bundled | Allowed |
| OpenBao | MPL-2.0 | Dev Compose; Helm references external | Allowed with care (unmodified) |
| NATS Server | Apache-2.0 | Yes | Allowed |
| Valkey | BSD-3-Clause | Yes | Allowed ([ADR-0009](../adr/0009-cache-valkey.md)) |
| Redis ≥ 7.4 | RSALv2 / SSPLv1 (7.4), + AGPLv3 option (8.x) | No | Not bundled |
| MongoDB server | SSPLv1 | No | Not bundled; the gateway only speaks its wire protocol ([ADR-0064](../adr/0064-mongodb-gateway.md)) |
| FerretDB (`ferretdb/ferretdb-eval`) | Apache-2.0 | No (CI test server only) | Allowed |
| ClickHouse (`clickhouse/clickhouse-server`) | Apache-2.0 | No (CI test server only) | Allowed |
| Microsoft SQL Server | Proprietary | No | Not bundled; the gateway only speaks TDS ([ADR-0065](../adr/0065-sqlserver-gateway.md)) |
| SQL Server 2022 Developer (`mcr.microsoft.com/mssql/server`) | Microsoft EULA (Developer edition: development and tests) | No (CI test server only; EULA accepted by the product owner, 2026-11-20) | Allowed for tests |
| SeaweedFS | Apache-2.0 | Dev Compose | Allowed ([ADR-0010](../adr/0010-object-storage.md)) |
| MinIO | AGPL-3.0 | No | Customer-operated only |
| Apache Guacamole guacd / FreeRDP (`guacamole/guacd:1.6.0`, Apache's image) | Apache-2.0 | Yes (Compose service, Helm sidecar; unmodified) | Allowed ([ADR-0067](../adr/0067-remote-desktops-through-guacd.md)) |
| Apache Guacamole guacamole-common-js 1.6.0 | Apache-2.0 | Yes (console, vendored in `web/src/vendor/guacamole` with its LICENSE and NOTICE; one change, stated in the file's header) | Allowed |
| NGINX (unprivileged image) | BSD-2-Clause | Yes (UI image) | Allowed |
| Distroless base images | Apache-2.0 (+ Debian package licences) | Yes | Allowed; ship package licence texts |
| Prometheus | Apache-2.0 | Optional | Allowed |
| Grafana | AGPL-3.0 | No (customer-operated; we ship dashboards JSON only) | Separate service only |
| Grafana Loki | AGPL-3.0 | No (export destination) | We only call its API |
| Elasticsearch | Elastic License 2.0 / SSPL / AGPL (triple) | No (export destination) | We only call its API |
| OpenSearch | Apache-2.0 | No (export destination) | Allowed |
| OpenTelemetry Collector | Apache-2.0 | Optional | Allowed |

Calling a network API of an AGPL/ELv2 service the customer operates does not
make BastionOS a derivative work; legal confirmation still required.

## 3. Go libraries (planned)

| Library | Licence | Use | Phase |
|---|---|---|---|
| Go standard library, `golang.org/x/*` (crypto/ssh, net, sync, term) | BSD-3-Clause | Everywhere | P0+ |
| `github.com/pkg/sftp` | BSD-2-Clause | SFTP | P1 |
| `github.com/coder/websocket` | ISC | Web terminal WebSockets (SSH gateway) | **in use** (SSH gateway) |
| `github.com/jackc/pgx/v5` (incl. pgproto3) | MIT | PG access and PG proxy | **in use** (control plane; tests of the database gateway and the end-to-end tests) |
| `github.com/jackc/puddle/v2`, `github.com/jackc/pgpassfile`, `github.com/jackc/pgservicefile` | MIT | pgx dependencies | **in use** |
| `github.com/google/uuid` | BSD-3-Clause | UUIDs (v7 for IDs) | **in use** |
| `github.com/openbao/openbao/api/v2` | MPL-2.0 | OpenBao client, used unmodified | **in use** (all Go services) |
| `github.com/hashicorp/go-retryablehttp`, `go-cleanhttp`, `errwrap`, `go-multierror`, `go-sockaddr`, `go-secure-stdlib/*`, `hcl` | MPL-2.0 | OpenBao client dependencies, unmodified | **in use** |
| `github.com/go-jose/go-jose/v4` | Apache-2.0 | OpenBao client dependency | **in use** |
| `github.com/mitchellh/mapstructure`, `github.com/go-viper/mapstructure/v2`, `github.com/ryanuber/go-glob` | MIT | OpenBao client dependencies | **in use** |
| `github.com/cenkalti/backoff/v5` | MIT | OpenBao client dependency | **in use** |
| `golang.org/x/net`, `golang.org/x/time` | BSD-3-Clause | OpenBao client dependencies | **in use** |
| `github.com/getkin/kin-openapi` | MIT | Request validation against the OpenAPI contract | **in use** (control plane) |
| `golang.org/x/crypto` (argon2, md4) | BSD-3-Clause | Argon2id password hashing (ADR-0019); MD4 of NTLM's NT hash through go-mssqldb (ADR-0099) | **in use** (control plane, database gateway) |
| `github.com/oapi-codegen/runtime` | Apache-2.0 | Runtime of the generated server | **in use** (control plane) |
| `github.com/oapi-codegen/oapi-codegen/v2` | Apache-2.0 | Code generator, build-time only (not linked) | **in use** (tooling) |
| `github.com/go-openapi/jsonpointer`, `github.com/go-openapi/swag/jsonname`, `github.com/santhosh-tekuri/jsonschema/v6` | Apache-2.0 | kin-openapi dependencies | **in use** |
| `go.yaml.in/yaml/v4` | Apache-2.0 and MIT | kin-openapi dependency | **in use** |
| `github.com/apapsch/go-jsonmerge/v2` | MIT | oapi-codegen runtime dependency | **in use** |
| `github.com/nats-io/nats.go` | Apache-2.0 | Audit events relayed to JetStream (ADR-0061) | **in use** (control plane) |
| `github.com/nats-io/nkeys`, `github.com/nats-io/nuid` | Apache-2.0 | nats.go dependencies (NKey credentials, IDs) | **in use** |
| `github.com/klauspost/compress` | Apache-2.0 / BSD-3-Clause / MIT | nats.go dependency (compression) | **in use** |
| `github.com/nats-io/nats-server/v2`, `github.com/nats-io/jwt/v2`, `github.com/minio/highwayhash` | Apache-2.0 | Embedded NATS server in tests only, not in the binaries | tests |
| `github.com/redis/go-redis/v9` | BSD-2-Clause | Valkey client | P1 |
| `go.mongodb.org/mongo-driver/v2` | Apache-2.0 | BSON of the MongoDB gateway (ADR-0064); its driver in the gateway's tests only | **in use** (database gateway) |
| `github.com/xdg-go/scram`, `github.com/xdg-go/pbkdf2`, `github.com/xdg-go/stringprep` | Apache-2.0 | SCRAM sign-in of the MongoDB gateway to servers | **in use** (database gateway) |
| `github.com/golang/snappy`, `github.com/youmark/pkcs8` | BSD-3-Clause, MIT | mongo-driver dependencies (tests only) | tests |
| `github.com/sijms/go-ora/v2` | MIT | Oracle Database client of the SQL workbench (ADR-0088); its MIT notice goes with the release notices (the SBOM lists it) | **in use** (database gateway) |
| `github.com/microsoft/go-mssqldb` | BSD-3-Clause | SQL Server driver in the database gateway's tests (ADR-0065); its `integratedauth/ntlm` package signs in Windows accounts (ADR-0099) | **in use** (database gateway) |
| `github.com/golang-sql/civil`, `github.com/golang-sql/sqlexp`, `github.com/shopspring/decimal` | Apache-2.0, BSD-3-Clause, MIT | go-mssqldb dependencies (tests only) | tests |
| `github.com/aws/aws-sdk-go-v2` | Apache-2.0 | S3 | P1 |
| `github.com/go-ldap/ldap/v3` | MIT | LDAP/AD | P1 |
| `github.com/ProtonMail/go-crypto`, `github.com/cloudflare/circl` | BSD-3-Clause | OpenPGP encryption of the accounts export with a passphrase (ADR-0132) | **in use** (control plane) |
| `github.com/coreos/go-oidc/v3` | Apache-2.0 | OIDC ID token verification and discovery (ADR-0031) | **in use** (control plane) |
| `golang.org/x/oauth2` | BSD-3-Clause | OIDC authorization code exchange with PKCE (ADR-0031) | **in use** (control plane) |
| `github.com/crewjam/saml` | BSD-2-Clause | SAML (to compare with alternatives) | P2 |
| `github.com/go-webauthn/webauthn`, `github.com/go-webauthn/x` | BSD-3-Clause | Security keys and passkeys (ADR-0056) | **in use** (control plane) |
| `github.com/fxamacker/cbor/v2`, `github.com/x448/float16` | MIT | go-webauthn dependencies (CBOR) | **in use** |
| `github.com/golang-jwt/jwt/v5` | MIT | go-webauthn dependency (metadata service, not used) | **in use** |
| `github.com/russellhaering/gosaml2` | Apache-2.0 | SAML 2.0 single sign-on (ADR-0058) | **in use** (control plane) |
| `github.com/russellhaering/goxmldsig` | Apache-2.0 | XML signatures for gosaml2 | **in use** |
| `github.com/beevik/etree` | BSD-2-Clause | gosaml2 dependency (XML tree) | **in use** |
| `github.com/mattermost/xml-roundtrip-validator` | Apache-2.0 | gosaml2 dependency (rejects XML that does not round-trip) | **in use** |
| `github.com/crewjam/saml` | BSD-2-Clause | Identity provider of the SAML tests only (`internal/sso/samltest`), not used to verify responses | tests |
| `github.com/jonboulle/clockwork` | Apache-2.0 | goxmldsig dependency (clock) | **in use** |
| `github.com/google/go-tpm` | Apache-2.0 | go-webauthn dependency (TPM attestation, not requested) | **in use** |
| `github.com/tinylib/msgp`, `github.com/philhofer/fwd` | MIT | go-webauthn dependencies | **in use** |
| `github.com/pquerna/otp` | Apache-2.0 | TOTP | P1 |
| `google.golang.org/grpc`, `google.golang.org/protobuf` | Apache-2.0, BSD-3-Clause | Internal RPC | P1 |
| `go.opentelemetry.io/otel` (otel, sdk, trace, metric, log, exporters/otlp/otlptrace/otlptracehttp), `go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp`, `go.opentelemetry.io/auto/sdk`, `go.opentelemetry.io/proto/otlp` | Apache-2.0 | Tracing | **in use** (all Go services) |
| `github.com/prometheus/client_golang`, `client_model`, `common`, `procfs` | Apache-2.0 | Metrics | **in use** (all Go services) |
| `github.com/beorn7/perks`, `github.com/cespare/xxhash/v2`, `github.com/felixge/httpsnoop` | MIT | Prometheus and otelhttp dependencies | **in use** |
| `github.com/munnerz/goautoneg`, `github.com/grpc-ecosystem/grpc-gateway/v2`, `google.golang.org/protobuf` | BSD-3-Clause | Prometheus and OTLP dependencies | **in use** |
| `github.com/go-logr/logr`, `github.com/go-logr/stdr`, `google.golang.org/grpc`, `google.golang.org/genproto/googleapis/*` | Apache-2.0 | OpenTelemetry dependencies (gRPC types only; the exporter speaks OTLP/HTTP) | **in use** |
| `golang.org/x/sys` | BSD-3-Clause | procfs dependency | **in use** |
| `github.com/go-mysql-org/go-mysql` | MIT (verify) | MySQL protocol | P2 |

The P0 socle used the Go standard library only. Modules marked **in use**
are now linked; `golang.org/x/text` and `golang.org/x/sync` (BSD-3-Clause)
come in as pgx dependencies. The authoritative list of linked modules per
image is the SPDX SBOM produced by CI.

## 4. Frontend libraries (P0)

| Library | Licence |
|---|---|
| React, React DOM | MIT |
| TypeScript | Apache-2.0 |
| Vite, @vitejs/plugin-react | MIT |
| Vitest, @testing-library/react, jsdom | MIT |
| ESLint, typescript-eslint, eslint-plugin-react-hooks | MIT |
| xterm.js (`@xterm/xterm`, P1) | MIT |
| openapi-typescript (dev dependency, generates `web/src/api-schema.gen.ts`) | MIT |

Transitive npm dependencies are checked by `license-checker` in CI against
the allow-list (P1 gate; reported, not blocking, in P0).

## 5. CI tooling (not distributed)

golangci-lint (GPL-3.0, used as a tool only, not distributed), gitleaks
(MIT), Trivy (Apache-2.0), Syft (Apache-2.0), govulncheck (BSD-3),
Helm (Apache-2.0), kubeconform (Apache-2.0), hadolint (GPL-3.0, tool only).
Using GPL tools in CI does not affect the licence of our code.

## 6. Obligations checklist for releases

- Ship a `THIRD_PARTY_NOTICES` file per image, generated from the SBOM.
- Include licence texts for Apache-2.0 NOTICE files and BSD/MIT attributions.
- MPL-2.0: provide a link to the unmodified source of OpenBao components.
- Debian packages in base images: include copyright files (present in
  distroless images under `/usr/share/doc`).
