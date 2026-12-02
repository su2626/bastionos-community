# ADR-0027: Panic mode, a targeted and a full freeze, lifted by a quorum of key holders

- Status: Accepted for P2 (product owner, 2026-11-18); amended by [ADR-0046](0046-panic-mode-implementation.md)
- Date: 2026-11-18

## Context

When an intrusion is suspected on the infrastructure behind the bastion
(or on the bastion itself), the operators need to stop every privileged
access at once, keep the evidence, and make sure one stolen administrator
account cannot simply undo it. Today they can terminate connections one
by one (EP-SSH-05) and disable users, assets or policies; nothing stops
everything in one step, and nothing prevents the same administrator from
reopening it.

The product owner asked for two levels and for a lift modelled on
OpenBao's unseal: several key holders, a threshold of them needed, the
number of keys and the threshold chosen by the customer at installation
(2 of 3, 3 of 5, …).

## Decision

**Two levels.**

1. **Targeted freeze**: one organization, or one user. Every open
   connection in scope is terminated (reason `panic`), new connections
   in scope are refused at the access decision, console sessions and API
   tokens of the frozen user (or of the organization's members, for the
   organization) are revoked. Lifted by an administrator holding the
   panic role, second factor asked again, reason required, audited. It
   does not seal anything.
2. **Full freeze**: the whole installation. All of the above for every
   organization, plus:
   - the gateways refuse every new connection and close the open ones,
     even if the control plane cannot be reached afterwards (the freeze
     is pushed to them and kept locally);
   - OpenBao is sealed (managed OpenBao) or, for a customer's own
     OpenBao, the bastion's token and AppRole secret are revoked, so no
     secret can be read until the lift;
   - the console stays readable for the investigation: audit trail,
     recordings already sealed, inventory and policies in read-only;
     nothing can be changed, nothing can be connected to;
   - everything is audited, including each lift attempt.

**Triggering.** A dedicated role (`panic:trigger`, separate from
`org_admin` so a SOC operator can hold it alone), a reason (required), the
second factor asked again at the moment of the action. Equivalent server
commands (`controlplane panic freeze --scope …`) for when the console is
not reachable; they need the database credentials like the other
break-glass commands. Triggering is easy on purpose: the cost of a false
alarm is an interruption, the cost of a slow freeze is the intrusion.

**Lifting the full freeze: a quorum of key holders.**

- At installation (or later, by the installation administrator, while not
  frozen), the customer chooses N key holders and a threshold K (default
  3 and 2; K ≥ 2, K ≤ N ≤ 10). The lift key is split with Shamir's secret
  sharing; each holder receives one share once, encrypted to them (shown
  once in the console after their second factor, or written to a file by
  the server command), and BastionOS keeps only the hash of the key, never
  a share.
- To lift, K holders each enter their share (console or server command),
  with their second factor; the shares are combined in memory, checked
  against the hash, and discarded. A partial lift times out after
  15 minutes, like OpenBao's unseal progress.
- A lift unseals or re-authorizes OpenBao (for a managed OpenBao, its own
  unseal keys remain the customer's; the BastionOS quorum only lifts the
  bastion's freeze), restores the gateways, and leaves revoked sessions
  and tokens revoked: users sign in again.
- Lost shares: re-keying needs the current quorum (like `bao operator
  rekey`). With fewer than K holders left, the documented recovery is the
  server-side break-glass command run by the database operators, logged
  as such.

## Consequences

- The gateways learn a "frozen" state they keep without the control
  plane; this builds on the control-plane-loss timeout of P1 and must be
  tested with the control plane down.
- Read-only console mode needs a global switch checked by every write
  endpoint; the API answers `423 FROZEN` while frozen.
- The key ceremony (N, K, distribution) belongs to installation and to
  the operations guide; the shares are as sensitive as OpenBao's unseal
  keys.
- Panic mode is part of the Community core: it is a safety control, not a
  premium feature.

## Alternatives considered

- **A single "big red button" lifted by any administrator**: one stolen
  administrator account undoes the freeze. Rejected.
- **Reusing OpenBao's own unseal as the lift**: does not work for a
  customer's existing OpenBao (we do not hold its keys) and ties the
  bastion's state to the vault's. Rejected; sealing OpenBao is one
  effect of the freeze, not its lock.
