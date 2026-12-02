# ADR-0094: Images published on GitHub Container Registry

- Status: Accepted (asked by the product owner, 2026-11-23: "ghcr.io alors"); signature amended 2026-11-25 (keyless)
- Date: 2026-11-23

## Context
A Docker Compose installation built every image from the source code on
the host: the host needed the repository, a Go and Node build and several
minutes of CPU. The air-gapped bundle (ADR-0066) covers hosts without
Internet access; connected hosts need a registry to pull from.

## Decision
- **GitHub Container Registry.** The CI's `publish` job pushes the seven
  Community images to `ghcr.io/su2626/bastionos/<service>` (controlplane,
  ssh-gateway, db-gateway, site-connector, access-relay, relay-entry, web);
  the premium repository's CI pushes its modules to
  `ghcr.io/su2626/bastionos-premium/<module>`.
- **When.** On a push to `main` and of a tag `vX.Y.Z`, only after every
  other job of the run passed (tests, scans, Compose smoke test, SSH
  end-to-end test, air-gapped bundle). Never on a pull request or the
  weekly scan.
- **Tags.** `main` follows the branch (version `0.0.0-main.<commit>`);
  `sha-<12 hex>` names one commit; a tag `v1.4.0` gives `1.4.0` and `1.4`
  (a pre-release, `1.4.0-rc.1`, gets no `1.4`). No `latest`: an
  installation names what it runs.
- **Checks before the push.** The images are built again in the job, from
  the runner's layer cache (the runners share one Docker daemon, so the
  `:dev` tags of the `images` job may be another run's). They must be
  built without Go tags (no development license, ADR-0081), run as
  non-root, and pass Trivy's secret scanner (no key, token or password in
  any layer) and its vulnerability scan (no fixable CRITICAL).
- **Credentials.** The job's `GITHUB_TOKEN` (`packages: write`) logs in
  to ghcr.io in a Docker configuration directory of the run, removed at
  the end, never in the runner user's `~/.docker` that the other runners
  share.
- **Signature.** Each pushed image is signed with cosign by digest,
  without a key (amended 2026-11-25, PT2-07 of
  [the second penetration test](../security/PENTEST-2026-11-25.md)): Fulcio
  certifies the run's GitHub Actions OIDC token, so the certificate names
  the repository, `ci.yml` and the ref (`main` or the version tag). The
  signature and the certificate go to the public Sigstore logs (Rekor,
  certificate transparency); they name the repository, the workflow, the
  ref and the commit, which the public installer already names, and no
  secret. A publish that cannot sign fails. No key is kept anywhere. The
  installer and `bastionos` check the signature of every BastionOS image
  they pull before running it, and run it by digest (`verify_image`);
  versions published before (1.0.0) pass with a warning. Verification:
  `cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '^https://github[.]com/su2626/bastionos/[.]github/workflows/ci[.]yml@refs/tags/v1[.]4[.]0$' <image>@sha256:…` for the tag `1.4.0`. The ref in the certificate must be the one of the tag pulled (amended 30/11/2026, W4-WEBINSTALL-01): `X.Y.Z` only from the run of `vX.Y.Z`, `X.Y` from a run of a `vX.Y.n` release, `main` from `refs/heads/main`; only `sha-<commit>` accepts main or a release. Otherwise whoever holds the registry account could point a tag at an older signed image.
  Before that amendment the images were signed with a key in a repository
  secret, without Rekor, only when the secret was set; it never was.
- **Visibility.** Packages created from a private repository are private.
  The Community packages may be made public by hand in their settings,
  once checked by the scans above; this cannot be taken back (a public
  image may have been copied). Premium packages are never public: their
  pull will be granted per license (to be designed with the Control
  Center).
- **Compose.** `compose.registry.yaml` (and `compose.premium-registry.yaml`
  for the modules) takes the build sections out; `registry.env.example`
  names the registry and the version. `compose.premium.yaml` takes
  `BASTION_PREMIUM_REGISTRY` and `BASTION_PREMIUM_VERSION`, by default
  those of the core.

## Consequences
- A connected host needs only `deploy/` and `scripts/dev-secrets.sh`.
- While the packages are private, pulling needs `docker login ghcr.io`
  with a token that can read them (`read:packages`).
- Release images refuse the development license: premium modules pulled
  from ghcr.io stay read-only until a real license is installed.
- One platform, `linux/amd64`, as the runners.
