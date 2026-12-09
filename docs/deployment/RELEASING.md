# Releasing a version

A version `X.Y.Z` is the tag `vX.Y.Z` on `bastionos` and on
`bastionos-premium`, the second built against the first. Builds of `main`
keep publishing `main` and `sha-<commit>` images and the archive
`enterprise/main/` (version `0.0.0-main.<commit>`) for test installations; a
customer installs a version.

## What a tag publishes

| Repository | Published | Where |
|---|---|---|
| `bastionos` | images of every service, `web`, `installer` (the deployment bundle), tags `X.Y.Z`, `X.Y`, `sha-<commit>`; signed with cosign without a key (GitHub Actions OIDC), checked by the installer and `bastionos` | `ghcr.io/su2626/bastionos/<service>` (private) |
| `bastionos` | the GitHub release `vX.Y.Z`, its notes taken from this version's section of [CHANGELOG.md](../../CHANGELOG.md) | the repository's releases |
| `bastionos-premium` | `bastionos-enterprise-X.Y.Z.tar.gz`, `manifest.json`, `manifest.json.sig` | R2 bucket `bastionos-releases`, prefix `enterprise/X.Y.Z/` |
| `bastionos` | the source of Community `X.Y.Z` under the AGPL v3, one commit and the tag `vX.Y.Z` on top of the previous versions, never this repository's history (job `community`, `scripts/public-snapshot.sh`) | `su2626/bastionos-community` (private until the product owner opens it) |
| `bastionos-premium` | the premium module images, same tags | `ghcr.io/su2626/bastionos-premium/<module>` (private) |

Nothing is public: the packages and the bucket stay private, the Control
Center hands out short-lived links to the archive after checking a license.

## Steps

1. **Core.** On a branch, set `version` and `appVersion` of
   `deploy/helm/bastionos/Chart.yaml` and `BASTION_LATEST` of
   `deploy/install/install.sh` to `X.Y.Z`, and write the section
   `## [X.Y.Z] - <date>` of `CHANGELOG.md`. `LICENSE` (the AGPL v3,
   ADR-0118) names no version and does not change. Merge once CI is green.
   The tag job (`scripts/release-check.sh`) refuses a tag whose version
   differs from the chart's or the installer's, or that has no section.
2. **Tag the core.** Nothing to do by hand: once that merge reaches main,
   the workflow *tag a version* (`tag.yml`) sees a chart version without a
   tag, runs the same checks, creates `vX.Y.Z` on the merge commit through the
   API and dispatches `ci.yml` on it (a tag created with the workflow's own
   token would start no run). It can also be run by hand on main, and
   pushing the tag yourself, `git tag -a vX.Y.Z -m "BastionOS X.Y.Z" && git push origin vX.Y.Z`,
   does the same. Wait for the `publish` and `release` jobs.
   The job *Community snapshot* then commits the tag's source to
   `bastionos-community`, once `scripts/public-snapshot.sh` and gitleaks
   found nothing private in it (no Enterprise code, no runner of ours, no
   secret, no license other than the AGPL v3, no development license root:
   the copy drops `dev_on.go` and every file built with the `devlicense`
   tag, which stay here for our tests). It needs the secret
   `COMMUNITY_PUSH_TOKEN`: a fine-grained token limited to
   `bastionos-community`, *Contents* and *Workflows* read and write (a
   snapshot carries `.github/workflows`); without it the job
   only warns. Pre-releases are not published there.
   The same job gives each version tag of `bastionos-community` its GitHub
   release, notes from this CHANGELOG (`scripts/community-releases.sh`);
   the workflow *community releases* does it by hand for older tags.
3. **Premium.** Set `enterprise/CORE_REF` to the full SHA of the core's tagged
   commit (`git rev-list -n1 vX.Y.Z`) and merge once CI is green. Premium's
   *tag a version* finds the core's tag on that commit and tags the merge
   commit `vX.Y.Z` the same way; the archive job refuses a `CORE_REF` that is
   not the core's `vX.Y.Z`. Wait for the R2 upload.
4. **Installer.** Copy `deploy/install/install.sh` of the tag to
   `install.sh` of `bastionos-install` (public): `curl … | sudo bash` with
   no version then installs `X.Y.Z`, and `bastionos upgrade` with no version
   on every installed host reads it there and upgrades to `X.Y.Z`. Publish it
   only once the images and the archive of `X.Y.Z` are there.
5. **Check** on a test host: `bastionos upgrade X.Y.Z` from the previous
   version, and `bastionos upgrade --edition enterprise` with a test license
   (the Control Center must answer links for `X.Y.Z`).

A version is never re-tagged: a fix is `X.Y.(Z+1)`. A pre-release is
`X.Y.Z-rc.N`; it gets no `X.Y` tag and the installer's default does not move (`BASTION_LATEST` stays).
