# Secrets review, 2026-11-24

Scope: the five repositories (core, premium, Control Center, installer,
website), every branch and the whole history; the CI workflows; the
published images and the Enterprise archive as CI builds them.

## Method

- gitleaks 8.28.0 (`gitleaks git --log-opts=--all`) with the repository
  configuration: no finding outside `.gitleaksignore`, whose entries were
  read again one by one (test fixtures, generated OpenAPI chunks).
- trufflehog (all detectors, unverified, whole history): only test
  fixtures (`u:q@db`, `bob:hunter2@example.org`), documentation examples
  of committed dependencies, and font names in the website.
- Searches of history and commit messages for workstation names, user
  folders, personal addresses, private networks of the development
  machines, and token prefixes (`ghp_`, `github_pat_`, `sk_live`,
  `whsec_`, `AKIA`, private key headers). Commit authors are `noreply`
  addresses only.

## Findings

1. **Development secrets committed once (history only).** On 2026-11-17
   two generated development passwords (`deploy/compose/.secrets/`, local
   PostgreSQL and Valkey of a development stack) were committed and
   removed 17 minutes later (#13); `.gitignore` excludes the folder since.
   They protect no installation: every stack generates its own with
   `scripts/dev-secrets.sh`, and the installer generates its own. The same
   commit tracked `web/node_modules`. Both stay in history; rewrite it (or
   publish a fresh history) before the core goes public.
2. **Development network addresses in test fixtures.** Four console and
   control plane tests used addresses of a real lab network; replaced by
   `10.20.30.x`. The earlier commits keep them.
3. Nothing else: no token, key or password in code, CI, fixtures or
   images; CI reads every credential from repository secrets; the public
   repositories (installer, website) run no workflow, so no outside pull
   request reaches the self-hosted runners.

## Licence and signing keys

- The development license root (ADR-0081) exists only under the
  `devlicense` build tag. Release images are checked three ways before
  publication: the `com.bastion-os.go-tags` label is empty, the control
  plane refuses `license dev`, and (new) no service binary holds the
  development seed string. The premium Enterprise archive gets the same
  binary check.
- Release builds trust no license root yet (`libs/go/license/anchor.go`,
  empty until the root key ceremony). The only key embedded is the public
  key of the Enterprise releases
  (`services/controlplane/internal/release/release-signing.pub`, identical
  to premium's `enterprise/release-signing.pub`). Private keys live only
  in repository secrets (cosign) and in OpenBao (Control Center).
