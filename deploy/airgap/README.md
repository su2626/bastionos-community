# BastionOS air-gapped bundle

One archive holds everything needed to install or upgrade BastionOS on a
host without Internet access (ADR-0066):

| Path | Content |
| --- | --- |
| `images.tar.gz` | the seven BastionOS images, the installer bundle image and the third-party images Compose starts (PostgreSQL, Valkey, NATS, OpenBao, SeaweedFS), for one platform |
| `images.txt` | every image of the archive; third-party ones with the registry digest they were pulled by |
| `deploy/` | the Compose files, the Helm chart, the OpenBao policies, the remote connector and relay files, the audit export dashboards |
| `scripts/` | `dev-secrets.sh` and the backup scripts |
| `docs/` | the deployment, backup and retention guides |
| `install.sh` | verification, loading and pushing of the images |
| `SHA256SUMS`, `SHA256SUMS.sig` | the checksum of every file, signed with the release key (Ed25519) |

The quickest way on a single Docker host: the one-line installer takes
the archive and does the rest, verification included (ADR-0095):

```sh
bash install.sh --bundle bastionos-airgap-1.4.0-linux-amd64.tar --pubkey bastionos-release.pub
```

`install.sh` comes from the public `su2626/bastionos-install` repository
(bring it in with the archive). The sections below are the steps by hand.

## 1. Bring the bundle in

Copy `bastionos-airgap-<version>-<platform>.tar` and the release public key,
obtained separately from the archive (the key in the archive would prove
nothing), then:

```sh
sha256sum -c bastionos-airgap-1.4.0-linux-amd64.tar.sha256   # optional: the transfer
tar -xf bastionos-airgap-1.4.0-linux-amd64.tar
cd bastionos-airgap-1.4.0-linux-amd64
./install.sh verify --pubkey bastionos-release.pub
```

`verify` refuses a bundle whose signature or a checksum does not match, or
that holds a file `SHA256SUMS` does not list. It needs `sha256sum` and
OpenSSL 3. `--unsigned` instead of `--pubkey` accepts a test bundle checked
by its checksums only.

## 2a. Single host with Docker Compose

```sh
./install.sh load --pubkey bastionos-release.pub
./scripts/dev-secrets.sh
BASTION_VERSION=1.4.0 BASTION_UPDATE_CHECK=false docker compose -f deploy/compose/compose.yaml up -d --no-build --pull never --wait
```

`--pull never` makes Compose fail rather than reach a registry, and
`BASTION_UPDATE_CHECK=false` keeps the control plane from looking for a
newer release on the Internet (ADR-0107; `controlplane.updateCheck.enabled=false`
with Helm), and from sending its usage report to the Control Center
(ADR-0133): with an Enterprise license, run `bastionos usage export` once a
month and upload the file in the customer portal. The license must be an
isolated one, agreed before it is issued: a connected license closes the
Enterprise functions after 14 days without the Control Center (ADR-0162).
The bundle's
Compose files name third-party images by tag (`postgres:17-alpine`): an
image loaded from an archive keeps no registry digest on every Docker image
store, and the archive is covered by the signed checksums instead.

**Upgrade.** Extract the new bundle next to the old one, copy
`deploy/compose/.secrets/` (and `deploy/connector/connector_token` on a
site) from the old bundle, then `load` and `up` as above. The volumes belong
to the Compose project `bastionos`, whatever the directory: they are kept.
Back up first ([BACKUP-RESTORE](docs/BACKUP-RESTORE.md)).

## 2b. Kubernetes with a private registry

```sh
docker login registry.example.internal
./install.sh push --pubkey bastionos-release.pub registry.example.internal/bastionos
helm install bastionos ./deploy/helm/bastionos \
  --set global.imageRegistry=registry.example.internal/bastionos ...
```

`push` tags each BastionOS image both as `REGISTRY/bastionos-<service>:<version>`
(the chart's names) and `REGISTRY/bastionos/<service>:<version>`
(`BASTION_REGISTRY` for Compose), and pushes the third-party images too.
PostgreSQL, OpenBao, NATS and Valkey are not deployed by the chart: operate
them as the [deployment guide](docs/DEPLOYMENT-AND-HA.md) describes.

## Building a bundle

From a checkout of the release, on a host with Internet access:

```sh
scripts/airgap-bundle.sh 1.4.0 --platform linux/amd64 --sign-key release.key
```

It builds the images (or takes `bastionos/<service>:<version>` with
`--no-build`), pulls the third-party images by digest, and writes
`dist/bastionos-airgap-1.4.0-linux-amd64.tar` and its `.sha256`. A signing
key pair is made with:

```sh
openssl genpkey -algorithm ed25519 -out release.key
openssl pkey -in release.key -pubout -out bastionos-release.pub
```

License and trust registry updates are files already, imported from the
console (`docs/features/LICENSE-VERIFICATION.md` in the repository): they
need no network either.

Links on this page are relative to the extracted bundle, where
`docs/` holds the deployment guides.
