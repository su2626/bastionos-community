# ADR-0095: One-line installer and the `bastionos` command

- Status: Accepted (asked by the product owner, 2026-11-23: "une install
  simplifiée", "curl … | bash -s 18.11.13 genre ça comme chez teleport",
  the public script in a dedicated public repository for now, bastion-os.com
  later)
- Date: 2026-11-23

## Context
Installing BastionOS on a Docker host meant cloning the repository, running
`scripts/dev-secrets.sh`, picking Compose overlays and setting variables by
hand (`compose.external-openbao.yaml`, `.secrets/`, `BASTION_PUBLIC_URL`...).
It left the whole source code on every host, git history included, although
the repository is private and premium code must never reach a customer.
ADR-0094 publishes the images on ghcr.io; nothing yet published the files a
host needs around them.

## Decision
- **The bundle is an image.** `build/docker/installer.Dockerfile` builds
  `ghcr.io/su2626/bastionos/installer:<version>`, `FROM scratch`, holding
  only `/bundle`: the Compose files an installation uses, the bundled
  OpenBao's configuration and policies, the operating scripts
  (`dev-secrets.sh`, backup and restore, the demonstration directory) and
  five guides. Its own `.dockerignore` lets nothing else into the context.
  It is never run: the bundle is copied out (`docker create`, `docker cp`).
  It is published with the same tags, checks, scans and signature as the
  other images (ADR-0094), so the bundle of a version cannot drift from its
  images, and it is as private as they are. No source code, Dockerfile or
  premium file is ever in it; the CI checks it.
- **A public bootstrap script.** `deploy/install/install.sh` holds no
  secret and nothing of BastionOS's code: it checks Docker, Compose ≥ 2.24
  and openssl, pulls the installer image of the version asked, signing in
  to the registry first when it must (account and token on the terminal,
  or `BASTION_REGISTRY_USER`/`BASTION_REGISTRY_TOKEN`), places the bundle
  in the directory asked (`/var/dck/bastionos` by default, `--dir`) and hands over to `bastionos install`.
  It is copied as is to the public repository `su2626/bastionos-install`,
  whose raw URL serves it, until it moves to bastion-os.com:

  ```sh
  curl -fsSL https://raw.githubusercontent.com/su2626/bastionos-install/main/install.sh | sudo bash -s 1.4.0
  ```

  On a host already installed, the same line upgrades. `--bundle <tar>`
  installs from an air-gapped bundle (ADR-0066), which now carries the
  installer image too; nothing is pulled then.
- **The `bastionos` command** (`deploy/install/bastionos`, in the bundle,
  linked from `/usr/local/bin` and `/usr/bin` as root, else
  `~/.local/bin`, its full path said when it is not in PATH) asks the questions on the terminal, even
  under `curl | bash`: the name users type, the console URL behind the
  customer's reverse proxy (the console needs HTTPS), the listening address
  and ports, OpenBao bundled or existing (address, namespace, mounts, the
  CA file or the one the server presents after its fingerprint is
  confirmed, one AppRole per component, checked with `openbao check` before
  the start), premium modules, the demonstration directory. Every answer can
  come from the environment (`BASTION_INSTALL_*`, `BASTION_PUBLIC_URL`,
  `BASTION_OPENBAO_*`), `--yes` takes the defaults. It writes
  `deploy/compose/.env` (mode 600) with `COMPOSE_FILE` naming the overlays,
  generates the secrets, pulls, starts with `--wait`, checks the health
  endpoints and sets the first administrator's password (generated and
  shown once unless given). French when the locale is French, English
  otherwise.
- **Operations.** `bastionos upgrade [V]` backs up first (ADR-0055;
  `--no-backup` skips it), keeps the previous bundle in `.previous/`, places
  the new one (configuration, secrets, backups and the registry login are
  kept), adds the secrets a new version needs and starts again; migrations
  run as before. Also `status` (with a warning 30 days before an internal
  certificate expires), `apply` after an edit of `.env`, `backup`,
  `restore`, `admin-password`, `logs`, `compose`.
- **Layout.** The installation mirrors the repository's paths
  (`deploy/compose`, `deploy/openbao/policies`, `scripts`), so the scripts
  and the Compose files' relative paths work unchanged, and a plain
  `docker compose` run in `deploy/compose` sees the same stack.
- **Registry login.** Kept in `<dir>/.docker` (mode 700), never in root's
  `~/.docker`, for the pulls of later upgrades. A read-only token
  (`read:packages`) is enough.

## Consequences
- An installation holds no source code: removing a checkout from a host
  installed by hand and installing it again with the script is the way to
  get there (backup, install on a fresh directory, restore).
- The installer image must be published before the one-line install works
  for a version: it is, by the publish job of ADR-0094.
- The topology is the same single-host Compose stack as before: the bundled
  OpenBao still unseals itself (ADR-0051), the internal certificates still
  come from `dev-secrets.sh` and last ten years (one year before
  1.6.5; `apply` and `upgrade` renew them, `status` warns), TLS of the
  console is left to the customer's reverse proxy. Helm installations are
  not concerned.
- Premium images stay private; until the Control Center grants pulls per
  license, a customer gets a registry token by hand.
- `deploy/install/install.sh` and the copy in `su2626/bastionos-install`
  must be kept identical.
