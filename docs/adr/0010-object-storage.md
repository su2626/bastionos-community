# ADR-0010: S3 API as the object storage contract

- Status: Accepted (2026-11-17)
- Date: 2026-11-17

## Context
Recordings and exports need object storage. The charter names S3/MinIO.
MinIO is AGPLv3, was put in maintenance mode and stopped publishing official
community images in 2025.

## Decision
- The contract is the **S3 API** (path-style and virtual-host, SigV4, TLS),
  with optional Object Lock (WORM) for immutable retention.
- BastionOS does not bundle a production object store. Supported targets:
  AWS S3 and S3-compatible services (Ceph RGW, SeaweedFS, Garage, MinIO
  deployments the customer already operates, cloud providers).
- Development Compose uses **SeaweedFS** (Apache-2.0) in S3 mode.
- Client library: AWS SDK for Go v2 (Apache-2.0).
- Recordings are encrypted **before upload** with envelope encryption
  (Transit data key per recording, AES-256-GCM chunks), so object storage
  never sees plaintext.

## Alternatives considered
- Keep MinIO as the reference: licensing and supply risk.
- Filesystem storage: no HA, no WORM.

## Consequences
Immutability depends on the customer's S3 backend supporting Object Lock;
documented per backend. Compatibility tests run against SeaweedFS in CI.
