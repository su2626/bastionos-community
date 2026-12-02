# ADR-0051: The Compose test stack survives a restart of the machine

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0007](0007-openbao.md) (OpenBao,
  machine identities), [ADR-0018](0018-customer-managed-openbao.md)
  (bundled or customer-managed OpenBao), [ADR-0048](0048-shared-services-lost.md)
  (losing shared services)

## Context

The Compose stack is what people install to try BastionOS, and what the
product owner tests on. It ran the bundled OpenBao in dev mode: in memory,
unsealed at start. After a restart of the machine, OpenBao came back
empty:

- the AppRoles were gone, so the control plane could no longer sign in to
  OpenBao (the console showed `BAD_RESPONSE`), until someone ran
  `openbao-bootstrap` again by hand;
- every account secret was gone, while PostgreSQL still listed the
  accounts;
- the Transit keys were gone: recordings made before the restart could no
  longer be replayed.

The other dependencies already kept their data in volumes.

## Decision

- **The bundled OpenBao keeps its data.** It runs as a server with
  integrated storage (raft) on the `openbao-data` volume, configured by
  `deploy/compose/openbao/openbao.hcl`. It stays in its own container, and
  `compose.external-openbao.yaml` still replaces it with an OpenBao the
  customer operates.
- **It unseals itself at each start, with a key kept on the machine.**
  OpenBao's `static` seal reads a random key from
  `deploy/compose/.secrets/openbao_unseal_key`, which
  `scripts/dev-secrets.sh` creates once with the other local secrets
  (git-ignored). This is for a test stack only: whoever can read that
  file and the volume can read every secret. The file says so, and so do
  `compose.yaml` and the deployment documents. In production, OpenBao is
  operated by its own team and unsealed by an HSM or a cloud KMS; the Helm
  chart never ships one.
- **`openbao-bootstrap` initializes it once.** On a new OpenBao it runs
  `bao operator init` with one recovery key, which it does not keep (the
  static key unseals; recovery is a test stack's reinstall). It creates a
  root token whose ID is the stack's existing
  `.secrets/openbao_dev_root_token`, then revokes the generated one, so no
  token is ever written anywhere new. As before, it then writes mounts,
  policies and one AppRole per component. It runs at each
  `docker compose up` and keeps a component's secret ID while it still
  works, so they do not pile up in the storage.
- **Nothing depends on start order.** At boot Docker starts the containers
  with their restart policy, all together, and the one-shot jobs do not
  run again. A component that starts before OpenBao is up stops and is
  restarted (ADR-0007).
- **A refused token is replaced at once.** A component whose OpenBao token
  is refused (403 on its own lookup, which every shipped policy allows)
  logs in again with the credentials of its files, at its next readiness
  probe, instead of waiting for its next renewal (up to 40 minutes). This
  is what happens after an OpenBao started again from empty storage, or
  restored, or when a token is revoked; it applies to every deployment. A
  token less than 30 s old is kept, so a policy without lookup cannot turn
  probes into a login loop.
- **A drill proves it.** `TestFailureDrills/machine_restarted`
  (`scripts/ha-drills.sh`) kills every container of the stack at once,
  starts them all together, and checks that the control plane is ready
  with every check ok, that a sign-in with an account's stored password
  works, that a recording made before replays and that a new one is
  stored. On the dev-mode OpenBao the same drill fails: the control plane
  is not ready five minutes later.

## Upgrading an existing stack

```sh
./scripts/dev-secrets.sh        # adds openbao_unseal_key, keeps the others
docker compose -f deploy/compose/compose.yaml up -d
```

PostgreSQL, object storage and their volumes are not touched: users,
assets, accounts, policies and the audit trail stay. OpenBao is recreated
with its new storage and initialized by `openbao-bootstrap`; the services
sign in to it again on their own within a minute (measured: control plane
`ready` 2 s after `up` returned, gateways signed in again 36 s after their
previous login). What the dev-mode OpenBao held in memory
is not carried over, as it would have been lost at its next restart
anyway: account secrets are entered again, and recordings made before the
upgrade cannot be replayed.

## Consequences

- A test stack keeps working after a restart of the machine, with nothing
  done by hand.
- The unseal key sits next to the data it protects: the stack is no safer
  than the machine's disk. Acceptable for a test stack, never for
  production, which is said wherever the bundled OpenBao is described.
- Panic mode's sealing of OpenBao (ADR-0047, proposed) is undone by a restart of the bundled one. It is meant for an
  OpenBao that is operated, not for this one.
- Tests still use a dev-mode OpenBao with a random root token
  ([TEST-STRATEGY](../quality/TEST-STRATEGY.md)): they need no persistence.

## Edition

Community: the Compose stack is part of the core.
