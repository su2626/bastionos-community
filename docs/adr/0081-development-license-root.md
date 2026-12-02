# ADR-0081: A development license root, for development images only

- Status: Accepted (option chosen by the product owner, 2026-11-21)
- Date: 2026-11-21
- Builds on: [ADR-0013](0013-licensing.md) (licensing),
  [ADR-0075](0075-premium-modules-and-module-grants.md) (premium modules)

## Context

The premium modules of P4 are gated by the license. No production root is
compiled in until the root key ceremony (ADR-0013), so every installation,
including a developer's, runs Community and the modules cannot be tried
end to end. The product owner chose to let development images, and only
them, accept a test license.

## Decision

- A second root, `dev-root`, exists only behind the Go build tag
  `devlicense` (`libs/go/license/dev_on.go`). Its private key, and the one
  of its operational key `dev-op`, are derived from a public label: anyone
  can sign with them, so they protect nothing and are never trusted by a
  release.
- `controlplane license dev [--installation ID]` prints, in a development
  build, the body of `PUT /system/license`: a registry (version 1) and an
  Enterprise license with every module, 100 privileged seats, valid for a
  year, bound to the installation when its ID is given. In a release build
  it fails and signs nothing. A development control plane logs a warning
  at startup.
- The image build takes `GO_TAGS`, empty or `devlicense`, and records it in
  the label `com.bastion-os.go-tags`. Compose passes `BASTION_GO_TAGS` to
  the control plane only; `make dev-license-image` builds it.
- Release builds are guarded three ways: a test without the tag checks
  that the development root is not compiled in and that a registry it
  signed is refused; CI checks that the images it builds carry no Go tags
  and that their `license dev` fails; the air-gapped bundle script builds
  without tags and refuses an image that carries any.
- A development license imported into an installation whose image is later
  rebuilt without the tag stops verifying (unknown root): the installation
  falls back to Community, as for any untrusted registry.

## Consequences

- A developer tries the premium modules with
  `BASTION_GO_TAGS=devlicense docker compose build controlplane`, then
  imports the output of `license dev` in Settings, License (the console
  splits a file holding both documents into the license and the
  registry), or sends it as is to `PUT /system/license`.
- The production root, its ceremony and Control Center issuance are
  unchanged.
