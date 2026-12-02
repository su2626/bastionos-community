# ADR-0066: Air-gapped installation bundle

- Status: Accepted (2026-11-20)
- Date: 2026-11-20

## Context
Some customers run BastionOS on networks with no Internet access: no
registry, no package mirror. P3 asks for an air-gapped bundle (EP-AIRGAP).
Licenses and trust registry updates are files imported from the console
already (ADR-0013), so the images and the deployment files are what is
missing.

## Decision
- One archive per version and platform,
  `bastionos-airgap-<version>-<platform>.tar`, built by
  `scripts/airgap-bundle.sh` from a release checkout. It holds:
  - the seven BastionOS images and the third-party images Compose starts,
    pulled by the digest the Compose files pin, in one `docker save`
    archive;
  - the Compose files (demonstration and test files left out), the Helm
    chart, the OpenBao policies, the remote connector and relay files, the
    audit export dashboards, `dev-secrets.sh` and the backup scripts, the
    deployment guides;
  - `install.sh`, `images.txt`, `SHA256SUMS` and `SHA256SUMS.sig`.
- **Integrity and origin.** `SHA256SUMS` lists every file of the bundle;
  its Ed25519 signature is made and checked with OpenSSL 3
  (`pkeyutl -rawin`), which an air-gapped host has more often than cosign.
  `install.sh` refuses to go on without `--pubkey` (or an explicit
  `--unsigned` for a test bundle), and refuses a bundle whose signature or
  a checksum does not match, or that holds a file the list does not name,
  apart from the installation's own (its secrets, connector token, `.env`).
  The public key is obtained separately from the archive. Image signatures
  with cosign in a registry (ADR-0016) stay as they are; this signature
  covers the bundle.
- **Third-party images by tag in the bundle's Compose files.** An image
  loaded from an archive has no registry digest on the classic Docker image
  store, so `image: name:tag@sha256:…` would make Compose pull. The bundle's
  copies name the tag only; the archive that provides it is covered by the
  signed checksums, and `images.txt` keeps the digests they were pulled by.
  The repository's files keep their digests.
- **Two ways in.** `install.sh load` loads the images into the local Docker
  for a single Compose host, started with `--pull never` so that Compose
  fails rather than reaches a registry. `install.sh push REGISTRY` also
  pushes them to a private registry, under the chart's names
  (`bastionos-<service>`, for `global.imageRegistry`) and Compose's
  (`bastionos/<service>`, for `BASTION_REGISTRY`).
- The production signing key is made offline, like the license root
  (ADR-0013), and is not created by this change; until then, bundles are
  built for tests only.

## Consequences
- An upgrade is a new bundle extracted next to the old one, with
  `deploy/compose/.secrets` copied over; the Compose volumes belong to the
  project `bastionos` whatever the directory.
- The archive is about 560 MB for linux/amd64; one per platform.
- CI builds a bundle from the images it builds, checks that a wrong key and
  an unchecked bundle are refused, loads it, and checks that every image the
  bundle's Compose files name is in it. A run on an empty Docker image store
  started the stack from the bundle alone (manual, 2026-11-20).
- Not done here: a bundle for the Kubernetes dependencies the chart does
  not deploy (PostgreSQL, OpenBao, NATS, Valkey operators), and an OS package
  mirror. Both belong to the customer's platform.
