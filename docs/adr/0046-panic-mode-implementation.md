# ADR-0046: Panic mode, how it is built

- Status: Accepted (architecture lead, 2026-11-19; to be reviewed by the product owner)
- Date: 2026-11-19
- Amends: [ADR-0027](0027-panic-mode.md) (scopes of the targeted freeze,
  how the lift quorum is held, who may trigger and lift)
- Related: [ADR-0044](0044-roles-by-function.md) and
  [ADR-0045](0045-custom-roles.md) (roles), [ADR-0039](0039-failure-drills-and-lost-gateways.md)
  (gateways losing the control plane), [ADR-0043](0043-access-relay.md)
  (access relays)

## Context

ADR-0027 decided what panic mode does. Building it raised questions the
ADR leaves open: what exactly a targeted freeze can name, how the lift
quorum is kept when several control-plane replicas sit behind a load
balancer, how holders receive their part, how a stolen administrator
account is kept from preparing its own quorum, and which roles carry the
new rights now that roles by function and custom roles exist.

## Decision

### Scopes

A freeze has one scope:

| Scope | Who may trigger | Effect |
|---|---|---|
| `installation` (full freeze) | `installation:panic:freeze` | every organization, see below |
| `organization` | `panic:freeze` in that organization | the organization |
| `user` | `panic:freeze` in the organization | that member, in that organization |
| `asset` | `panic:freeze` in the organization | that asset (suspected compromised) |

Every freeze, whatever its scope:

- marks the open connections in scope for termination (reason `panic`):
  the gateway that holds each one closes it at its next heartbeat (5 s by
  default), like a termination by an administrator;
- answers "terminate" to the heartbeat of any connection in scope, even
  one authorized in the instant before the freeze;
- refuses, at the access decision, every new connection in scope (reason
  `frozen`), whatever the protocol, the gateway, the site connector or the
  relay it comes through: they all go through that one decision. The user
  is told only "Access denied", so a suspect account is not warned that
  it was spotted; a freeze of the asset alone is the exception (reason
  `asset_frozen`, amended 2026-12-11): the asset is suspect, not the user,
  so the console refuses the terminal ticket or the database token at once
  (`ASSET_FROZEN`) and the gateways say that the asset is frozen;
- refuses new live monitors and session-share joins in scope;
- revokes the console sessions of the users in scope (the frozen user;
  every member of a frozen organization; everybody for the full freeze);
  they may sign in again, and still cannot connect.

Several freezes may be active at once; each is lifted on its own.

The **full freeze** adds:

- the console and the API are read-only: every state-changing operation
  answers `423 FROZEN`, except signing in and out, the second factor, and
  the panic-mode operations themselves (see the quorum);
- a targeted freeze cannot be lifted while the installation is frozen.

A targeted freeze does not make the console read-only: the
organization's administrators need it to disable accounts, change
policies and rotate secrets before they lift it.

### Rights

- `panic:freeze` and `panic:lift` are organization permissions, held by
  `org_admin`. Both are **assignable** to custom roles (ADR-0045): a SOC
  team's role can freeze without administering anything. They do not open
  the way to other rights, unlike the three permissions ADR-0045 keeps out.
- A new built-in role, `org_responder` (incident responder), holds
  `organization:read`, `panic:freeze`, and `members:read` and
  `assets:read` to pick what to freeze. Bound in the system organization
  it also holds `installation:panic:freeze` and `installation:panic:read`:
  the dedicated role of ADR-0027, for a SOC operator who may trigger the
  full freeze and nothing else.
- `installation:panic:read` (system `org_admin`, `org_auditor`,
  `org_responder`) shows the freezes of every organization and the quorum.
- `installation:panic:configure` (system `org_admin` only) chooses the key
  holders and the threshold, under the rules below.
- Every signed-in user sees whether the installation is frozen (a banner);
  only the rights above show who froze what and why.

### Second factor, reason

Triggering and lifting ask for the second factor again in the request
(a TOTP code; a recovery code is refused) and a reason (1 to 500
characters). Triggering is the one exception to the second factor: a
user who has no authenticator app (possible only while administrators
are not required to enrol) may still trigger, and the audit event says
`second_factor: none`. Stopping access must never wait for a missing
setup. Lifting and presenting a key always need it.

### The lift quorum

ADR-0027 described Shamir's secret sharing with the combined key checked
against a hash. Nothing is ever decrypted with that key: it only proves
that K holders agree. Combining shares also needs them in one process's
memory, which does not hold with several control-plane replicas behind a
load balancer (each holder's request may reach another replica), unless
the shares are stored, which ADR-0027 forbids.

So each holder has **their own key**, and the quorum is K distinct
holders presenting a valid key:

- A key is 32 random bytes, shown once as a 52-character base32 text
  (`BPK1-…`), generated by the server when the holder asks for it, signed
  in, with their second factor. BastionOS keeps only a SHA-256 hash of it
  (the key carries 256 bits, so a hash suffices) and the generation it
  belongs to. No administrator ever sees another holder's key.
- A key is bound to its holder: presenting it requires being signed in as
  that holder, with their second factor. A stolen key alone, or a stolen
  account alone, is not enough.
- A lift is in progress from the first valid presentation; the holders
  who presented are stored (who and when, never the key). It expires
  15 minutes after the first presentation, like OpenBao's unseal
  progress. The K-th distinct holder lifts the full freeze in the same
  transaction. Each attempt, valid or not, is audited.
- The configuration: N holders (2 to 10, distinct active users with a
  confirmed authenticator app) and a threshold K (2 ≤ K ≤ N), 3 and 2 by
  default in the console. The quorum is **armed** once at least K holders
  have generated their key; the console warns while it is not.
- **Changing** the holders or the threshold: at the first set-up, until
  a generation has ever been armed, by `installation:panic:configure`
  alone (installation). Once any generation has been armed, the change is proposed by `installation:panic:configure` and
  applied only when K holders of the current configuration approve it by
  presenting their key, the same way as a lift (`rekey`). A stolen
  administrator account therefore cannot name accounts it controls as
  holders. A new configuration starts a new generation: every holder,
  kept or new, generates a new key. While that new generation collects
  its keys, a further change still waits for approval by its holders (no
  window where the administrator alone decides again).
- Nothing about the quorum changes while the installation is frozen,
  except presenting keys to lift it: no proposal, no key generated, and no
  `rekey` presentation (a new generation would void the keys that lift
  the freeze).

The guarantees of ADR-0027 hold: K holders are needed, BastionOS keeps no
key, a lost key is replaced by a rekey with the current quorum, and with
fewer than K holders left the documented recovery is the break-glass
command.

### The full freeze without a quorum

A full freeze may be triggered while the quorum is not armed: stopping
an intrusion matters more. The console says so before confirming, and
the lift then needs the break-glass command.

### Break-glass commands

`controlplane admin panic status`, `… panic freeze --reason …` and
`… panic lift --id … --reason …` run on a server with the database
credentials, like the other break-glass commands. They act without the
console (to freeze when the console is unreachable, or to lift without
a quorum) and are audited with the actor `break_glass`.

The names above are the generic form. The shipped container images install
every service from one binary at `/usr/local/bin/service`, so in a deployment
the commands run as `docker exec <control-plane container>
/usr/local/bin/service admin panic …`. The command prints its usage under the
name it was invoked with, rather than a hard-coded one, so the printed line
can be copied as is.

### Audit

`bastionos.audit.panic.frozen/v1` (written in the transaction that records
the freeze), `…panic.freeze_applied/v1` (the connections and sessions
ended, once done), `…panic.lifted/v1`,
`…panic.key_presented/v1` (with `accepted` and the progress),
`…panic.quorum_changed/v1`, `…panic.key_generated/v1`; each termination
is a `session.terminated` event with reason `panic`.

### Left for later

- Gateways keeping the full freeze when they lose the control plane:
  today they cut every session after the control-plane loss limit
  (15 minutes by default, ADR-0039), and the control plane refuses every
  new connection, so nothing new opens; a gateway that kept the state
  locally would also refuse at once while cut off.
- Sealing a bundled OpenBao, or revoking the bastion's token for a
  customer's own OpenBao: while frozen, the control plane already refuses
  every checkout of a secret (no connection is authorized). Sealing is
  defence in depth against a compromised control plane, and needs the
  unseal keys or an operator afterwards; it will come with the operations
  guide.
- Cutting the links of the access relays and site connectors: nothing
  passes through them while every connection is refused.

## Consequences

- One check, in the access decision and in the heartbeat, covers SSH,
  SFTP, the web terminal, ad hoc commands, databases, jump hosts, site
  connectors and relays.
- Every write of the API passes one middleware that asks whether the
  installation is frozen: one indexed query per state-changing request.
- Migration: tables `panic_freezes`, `panic_quorum`, `panic_holders`,
  `panic_presentations`, and the role `org_responder` added to the role
  check of `role_bindings`.

## Alternatives considered

- **Shamir as written in ADR-0027**: the shares would have to be stored
  between the holders' requests to work behind a load balancer.
  Rejected; per-holder keys keep the same threshold guarantee.
- **The quorum chosen freely by an administrator at any time**: one
  stolen administrator account names its own holders before freezing is
  needed. Rejected once the quorum is armed.
- **Read-only console for targeted freezes too**: the organization could
  not be repaired before the lift. Rejected.
