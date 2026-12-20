# ADR-0150: Shared files of high availability without the root token of OpenBao or the CA key

- Status: Accepted
- Date: 2026-12-19
- Builds on: [ADR-0051](0051-compose-stack-survives-restart.md),
  [ADR-0144](0144-joining-a-host.md),
  [ADR-0146](0146-everything-included.md)

## Context

A host joins an installation from the console (ADR-0144): `bastionos apply`
on the first host stores `.env` and `.secrets/` in OpenBao, under
`orgs/<System>/installation/ha-bundle`, and the control plane seals them for
the joining host once an administrator accepts it.

The security audit of 19/12/2026 (G1) found that `.secrets/` holds the
root token of the bundled OpenBao (`openbao_dev_root_token`, ADR-0051) and
the key of the internal CA (`internal-tls/ca.key`). The control plane's
policy reads all of `orgs/*`, and the archive stays there for good: whoever
held the control plane's AppRole token was root of OpenBao (SSH and
database authorities, Transit keys, internal CA), far more than the
secrets of the KV it reads already.

A joining host needs neither: its OpenBao joins a cluster that is set up
(mounts, policies, AppRoles), and its certificates were made on the first
host by `bastionos ha init` and travel in `.secrets/ha-nodes/`. It only
needs AppRole credentials for its own services.

## Decision

1. **A join token.** `scripts/dev-secrets.sh` makes
   `.secrets/openbao_join_token`. On the first host, `openbao-bootstrap`
   (holding the root token) writes the policy `bastionos-join` (read the
   three AppRoles' role IDs, make and look up their secret IDs, renew
   itself) and creates the token with that ID: orphan, no default policy,
   periodic (768 h), renewed by every start of a host.
2. **A joined host bootstraps with it** (`BASTION_OPENBAO_JOIN_ONLY=yes`):
   no mount, policy or role is written there, only its identities. An
   expired token says to run `bastionos apply` on the first host.
3. **The root token and the CA key stay on the first host.**
   `ha_publish` leaves `openbao_dev_root_token`, `internal-tls/ca.key` and
   `ca.srl` out of the archive; the control plane strips them too when it
   stores or delivers an archive (bastionos-premium), and destroys the
   older versions of the archive, which an earlier version published with
   them.
4. A joined host's backup skips the OpenBao snapshot: the first host's
   backup takes the cluster's.

## Consequences

- The control plane's token gives what a joined host has: the AppRoles of
  the installation's own services, no root.
- Installations of 1.6.0 that published the archive: their root token was
  readable by the control plane. The next `bastionos apply` stores the new
  archive and destroys the old versions; the root token itself does not
  change (rotate it by hand if the control plane may have been taken).
- The join token is a secret of the shared files: whoever holds it gets
  the services' AppRole credentials, which the control plane holds anyway.
