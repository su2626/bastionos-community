# ADR-0040: Zones and jump hosts

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Backlog: EP-SSH-09 (SCP and jump hosts / zones)
- Builds on: [ADR-0024](0024-policy-actions.md) (actions),
  [ADR-0028](0028-reusable-accounts.md) (reusable accounts),
  [ADR-0035](0035-adhoc-commands.md) (ad hoc commands)

## Context

Customers keep servers on networks the bastion cannot reach: a DMZ, a
production segment behind a firewall, a site network. A host on that
network, reachable from the bastion with SSH, is already the way in. The
SSH gateway connected to each asset directly, so those servers could not be
added.

SCP, the other half of EP-SSH-09, needs nothing new:
[SSH-FILE-TRANSFERS](../features/SSH-FILE-TRANSFERS.md) already covers it.
OpenSSH 9.0 and later send `scp` over SFTP, audited per file with the
upload and download actions. Legacy SCP (`scp -O`) runs as a command
(`scp -t` or `scp -f` with its paths): it needs `connect`, is in the
command records and the recording, and command policies can refuse it.

## Decision

- **A zone groups assets reached through one jump host.**
  - A zone has a name (unique per organization), a description and one
    jump account.
  - An asset is in at most one zone (`assets.zone_id`). An asset in no
    zone is reached directly, as before.
- **The jump account is an ordinary account of the inventory.**
  - It must belong to an asset reached with SSH (its SSH port is used).
  - That asset must be in no zone itself: one hop only. An asset that is
    a zone's jump host cannot be put in a zone either. Both checks run
    under row locks, so two concurrent changes cannot build a chain.
  - Its secret lives in OpenBao like any account's, its own or that of
    the reusable account it follows.
  - Users need no right on the jump host. The bastion uses the jump
    account, as it uses the target's account. An access policy on the
    jump host is only needed to open sessions on the jump host itself.
- **The control plane hands the jump to the gateway.**
  - When the asset of a connection is in a zone, the grant carries the
    jump host: its address and SSH port, the username, the credential
    wrapped for this connection (single use), and its trusted host key.
  - Reading it again under the zone's lock, after the secret is checked
    out, keeps a jump account changed meanwhile out of the grant.
  - The connection records the jump account (`connections.jump_account_id`),
    and the access decision's audit event names it.
  - Refusals, audited as access decisions:
    - `jump_unavailable`: the jump account is disabled or has no secret,
      or its asset is disabled or no longer reached with SSH.
    - `jump_unsupported`: the gateway does not go through jump hosts. It
      says so in its requests (`jumps`). The database gateway does not
      yet, and neither do SSH gateways of a previous version, which would
      otherwise try the asset directly.
- **The gateway goes through the jump host.**
  - It signs in on the jump host, then opens a `direct-tcpip` channel to
    the target and runs SSH to the target inside it.
  - The jump host sees only an encrypted stream: credentials, commands
    and recordings stay between the gateway and the target.
  - Each host key is checked as its own, trusted on first use:
    - The target's key goes on the target's asset.
    - The jump host's key goes on the jump host's asset (`jump: true` on
      the host-key report).
    - A different jump host key fails the connection as
      `jump_host_key_mismatch`.
  - Sign-in and connection to the target are bounded as before (10 s each).
    A channel through a jump host has no deadlines, so the handshake is
    bounded by closing the connection instead.
  - The connection to the jump host lives as long as the one to the
    target.
- **Changes apply to the next connections.** A new jump account, or an
  asset moved out of its zone, does not touch sessions already open.
- **What cannot be deleted while it is used:**
  - A zone that has assets (`409 ZONE_NOT_EMPTY`).
  - An account that a zone or a past connection uses as its jump, nor
    its asset (`ASSET_IN_USE`, `ACCOUNT_IN_USE`), as for any account
    with history. Since [ADR-0164](0164-deleting-an-asset-and-its-history.md)
    the asset can go once no zone uses it (`ASSET_IS_JUMP_HOST`).
- **API and console.**
  - The API adds `/orgs/{orgId}/zones` (searchable, paginated) and
    `zone_id` on assets, with a filter on the asset list. Zones need the
    asset permissions (`assets:read`, `assets:write`).
  - The console has a Zones page, in both layouts. The jump account is
    found with a search field across every asset's accounts.
  - The asset form and the asset page pick the zone with a searchable
    field, and the asset list filters by zone.

## Consequences

- An asset that only a jump host reaches can be added, with recording,
  command policies, live monitoring and sharing unchanged. All of these
  happen on the gateway, which still terminates both SSH connections.
- The jump host must allow TCP forwarding for the jump account
  (`AllowTcpForwarding`). A refusal shows the user that BastionOS could
  not open a session on the target, and the gateway logs the reason.
- The database gateway cannot reach databases in a zone yet. A
  connection to one is refused (`jump_unsupported`) rather than tried
  directly. It can follow the same pattern later.
- Chains of jump hosts (`ProxyJump a,b`) are not supported. One hop
  covers a network behind a single entry point. A remote gateway (P2) is
  the answer when even that entry point is missing.

## Edition

Community: reaching the assets is part of the core.
