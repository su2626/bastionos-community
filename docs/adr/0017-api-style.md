# ADR-0017: API style and versioning

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Decision
- Public API: REST/JSON under `/api/v1`, described by OpenAPI 3.1 in
  `api/openapi/` as the source of truth (contract-first; server stubs and
  TypeScript client generated).
- Errors: RFC 9457 problem details with a stable `code`.
- Pagination: cursor-based; filtering via explicit query parameters.
- Idempotency: `Idempotency-Key` header on creating POSTs.
- Internal gateway ↔ control plane: gRPC with protobuf in `api/proto/`,
  checked with `buf lint` and `buf breaking`.
- Versioning: additive changes within a major version; breaking changes
  require `/api/v2` and a deprecation window of at least two minor releases.

## Alternatives considered
- GraphQL: harder to authorize per field and to rate-limit.
- gRPC-Web for the UI: worse tooling for an admin SPA.
