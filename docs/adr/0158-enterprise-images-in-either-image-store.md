# ADR-0158: Enterprise images checked in either Docker image store

- Status: Accepted (2026-12-22)
- Date: 2026-12-22
- Extends: [ADR-0098](0098-community-core-and-enterprise-build.md) (§6, the
  signed Enterprise archive)

## Context

`bastionos upgrade --edition enterprise` and `bastionos upgrade` of an
Enterprise installation load the verified archive (`docker load`) and then
check that each tag now names the image of the signed manifest: Docker's
`{{.Id}}` must equal the manifest's ID, the image's config digest
(bastionos-premium reads it from the `manifest.json` of `docker save`).

That ID is the config digest only in Docker's classic image store. In the
containerd image store, the default of a recent Docker installed from
scratch (Docker 29 here), `{{.Id}}` is the digest of the descriptor the
archive's `index.json` names for the tag: an image manifest (an archive
saved from a classic store) or an image index (saved from a containerd
store). The same, sound archive was refused on such a host ("the loaded
image is not the manifest's"), as seen on 22/12 with 1.6.2.

## Decision

1. The control plane's `license release fetch|verify`, once the manifest's
   signature and the archive's SHA-256 are checked, reads the archive's
   `index.json` and its small blobs (`release.StoreDigests`). For each
   image of the manifest, the descriptor `index.json` names for it
   (`io.containerd.image.name`) is kept only when it leads, through blobs
   whose content hashes to their name, to the manifest's config digest: an
   image manifest whose config it is, or an index one of whose manifests
   present in the archive is such a manifest.
2. It prints them after the image lines, one line `store NAME ID` each.
   A CLI before 1.6.3 ignores these lines (their first word is not an
   image name), so an older CLI with a newer control plane behaves as
   before.
3. `enterprise_load` accepts, for an image, its config digest or one of
   its `store` IDs, nothing else. A tag left on another image, or an ID
   given for another image, is still refused.

## Consequences

- The check is as strong as before: every accepted ID is bound, through
  the checked archive, to the config the signed manifest names.
- An archive without `index.json` (written by a Docker before 25) gives no
  `store` line: only the config digest is accepted, as before.
- The CLI that loads is the installed one: a 1.6.2 CLI on a containerd
  image store still refuses the 1.6.3 archive. Changing the edition with
  the 1.6.3 CLI, and every later upgrade, work in both stores.
- Tests: `release/stores_test.go` (archives of both stores, forged blob,
  another config), `scripts/installer-version-test.sh` (the CLI's
  decisions), and the post-release install test of premium ADR-0015 on a host in
  the containerd image store.
