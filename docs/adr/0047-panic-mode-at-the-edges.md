# ADR-0047: Panic mode at the edges: gateways cut off, OpenBao sealed

- Status: Accepted (product owner, 2026-11-20, answers to the questions
  below; the architecture lead settled the customer-owned OpenBao case)
- Date: 2026-11-19
- Completes: [ADR-0027](0027-panic-mode.md) and
  [ADR-0046](0046-panic-mode-implementation.md) ("Left for later")
- Related: [ADR-0039](0039-failure-drills-and-lost-gateways.md) (gateways
  losing the control plane), [ADR-0038](0038-view-relay-between-gateways.md)
  (direct mTLS link between gateway replicas)

## Context

ADR-0027 asks for two things at the edges of the installation during a
full freeze. ADR-0046 left both for later:

1. The gateways refuse every new connection and close the open ones,
   "even if the control plane cannot be reached afterwards (the freeze is
   pushed to them and kept locally)".
2. OpenBao is sealed, or, when the customer runs their own OpenBao, the
   bastion's token and AppRole secret are revoked. No secret can then be
   read until the lift.

Since #127 the freeze already reaches the gateways in two ways:

- **New connections.** Every connection, ticket, ad hoc run and database
  session is authorized by the control plane (`connect.Authorize`), which
  refuses while frozen. A gateway cannot open anything on its own: it holds
  no credential until the control plane hands over a wrapped one.
- **Open connections.** Each one is reported every 5 s (heartbeat). The
  answer `terminate` ends it, so the gateway cuts it within one heartbeat.

## Analysis

### 1. Gateways and the control plane

Three cases:

| Case | Today | What a push would add |
| --- | --- | --- |
| The gateway still receives the `terminate` answers after the freeze, then loses the control plane | Every open connection was cut by the heartbeat that received the answer (≤ 5 s). A new connection needs the control plane, which is unreachable or refusing. **ADR-0027's "afterwards" requirement holds once each session's next heartbeat has been answered.** | Nothing |
| The gateway loses the control plane within the first heartbeat after the freeze, before a session's heartbeat is answered | That session has not learned of the freeze: it lasts until the loss limit, like the next row | Nothing in a full partition; the cut in the asymmetric case |
| The gateway lost the control plane before the freeze, both ways (full partition) | Open connections stay until the loss limit (`BASTION_SSH_CONTROLPLANE_LOSS_LIMIT`, `BASTION_DB_CONTROLPLANE_LOSS_LIMIT`, 15 min by default, ADR-0039), then are cut as `control_plane_lost`. Nothing new opens. | Nothing: no message can cross a full partition |
| The gateway cannot reach the control plane, but the control plane can reach the gateway (for example its load balancer is down) | Same as above: up to the loss limit | The cut within seconds |

A push only helps in the third, asymmetric case. It would cost:

- **A new trust direction.** Today only the gateways call the control
  plane, and the replicas' peer listener (ADR-0038) admits SSH gateway
  identities only. A push makes the control plane a client of every
  gateway. Each gateway then needs a listener that admits the control
  plane's mTLS identity, plus an endpoint that cuts connections. That
  endpoint is a new way to end every session if the control plane's key
  leaks, and the database gateway has no peer listener to reuse.
- **Knowing the replicas.** The control plane only knows the replicas that
  hold an open connection (`connections.gateway_peer`). Those are exactly
  the ones that matter, but the list misses a database gateway, which
  records no peer.

**Recommendation: no push for now.** Instead:

- (a) Write in the operations guide that the loss limit is also the longest
  time a session can survive a freeze while its gateway is cut off. A site
  that wants less sets it lower (30 s minimum). The limit cannot fall below
  the time a control-plane failover takes, or a failover would cut every
  session (ADR-0039).
- (b) Keep the freeze locally: a heartbeat answer that says "frozen" sets a
  flag on the gateway, and the gateway refuses new connections before it
  even asks the control plane. Once the freeze has ended every session,
  no session heartbeat is left to clear the flag, so the gateway also polls
  a gateway-level status (`GET /gateway/v1/panic`, every heartbeat
  interval, over the same mTLS client) and clears the flag only on an
  answer that says "not frozen". If that poll cannot reach the control
  plane, the flag stays. This is defence in depth if a compromised
  control plane were to answer "allowed" to a connection. It does not
  change the cases above.
- (c) Come back to the push if a customer runs a topology where the
  asymmetric case is likely, for example gateways reaching the control
  plane only through a load balancer that is itself a single point of
  failure.

### 2. Sealing OpenBao

While frozen, the control plane already refuses every checkout of a secret,
because no connection is authorized. Sealing protects against something
else: a **control plane that is compromised**, or whose database was
altered to look unfrozen, and then reads secrets. It is defence in depth
behind the freeze.

**Lockout risks (the reason this is a decision for the product owner):**

- **Unsealing needs the OpenBao unseal keys** (or the auto-unseal KMS),
  which are distinct from the BastionOS lift keys. If those keys are not
  at hand when the quorum lifts the freeze, the bastion stays without
  secrets after the lift. Nobody can connect with a stored credential
  until an operator unseals, possibly hours later.
- **A shared OpenBao** used for other things (other applications, PKI)
  would be sealed for everyone. Sealing a customer's own OpenBao is
  therefore out of the question. For it, ADR-0027 already says to revoke
  the bastion's token and AppRole secret instead, which needs an
  administrator of that OpenBao to issue new ones after the lift.
- **The seal needs a token with `sys/seal`**, which today's AppRole policy
  does not hold on purpose. Granting it means a stolen control-plane token
  can seal OpenBao too, which is a denial of service on the secrets.
- **High availability:** a sealed Raft cluster must be unsealed node by
  node.
- **Dev mode** (Compose demo) cannot be sealed meaningfully: it is
  in-memory and unsealed at start.

**Options:**

| Option | What happens in a full freeze | After the lift |
| --- | --- | --- |
| A. No sealing (today) | Secrets refused by the control plane only | Nothing to do |
| B. Revoke the bastion's own token (all deployments) | The control plane revokes its own token (`auth/token/revoke-self`); a compromised control plane has no token left. The AppRole secret stays, so this only holds until the next login. | The control plane logs in again with its AppRole at the lift |
| C. B + revoke the AppRole secret ID | No login possible until an operator issues a new secret ID | An OpenBao administrator issues a new secret ID, by hand |
| D. Seal a bundled OpenBao | OpenBao sealed | An operator unseals with OpenBao's own keys |

**Recommendation:**

- **Option C** for a customer's own OpenBao, as ADR-0027 asks.
- For the bundled OpenBao, **option D, off by default**, enabled by a
  setting, and described in the operations guide together with the unseal
  keys that must be at hand.
- In both cases, a full freeze triggered **while the quorum is not armed**
  does not touch OpenBao. It is already the "stop now, sort out later"
  case.

## Decision

The product owner answered on 2026-11-20:

1. **Two kinds of full freeze, chosen after clicking the button.** "Freeze
   BastionOS" is today's full freeze. "Freeze BastionOS and OpenBao" also
   seals OpenBao (`sys/seal`). The choice is offered once the reason is
   typed and the button clicked, in place of the plain confirmation.
2. **The loss limit is documented and becomes a setting** in BastionOS's
   installation settings, not only an environment variable.
3. **No push channel** to the gateways (recommendation of the analysis).
4. **Whoever triggers a targeted freeze may lift it** (few administrators;
   nobody should be stuck).

How it is built:

- **Installation settings** (new table `installation_settings`, one row):
  - `gateway_loss_limit_seconds`: 0 (never) or 30 to 86 400. The gateways
    receive it with every heartbeat answer and apply it from then on; until
    they hear it, their `BASTION_*_CONTROLPLANE_LOSS_LIMIT` applies. The
    value matters precisely while the control plane is out of reach, so a
    gateway keeps the last value it heard.
  - `openbao_seal_allowed`, off by default. Sealing an OpenBao affects
    everyone who uses it. The installer turns it on only for an OpenBao
    dedicated to BastionOS (the bundled one, or a customer cluster used by
    BastionOS alone), and adds `sys/seal` to the control plane's policy
    (`controlplane openbao policy --allow-seal`). Off, the "BastionOS and
    OpenBao" choice is shown greyed, with the reason.
  - Read with `installation:panic:read`, changed with
    `installation:panic:configure` and the code of the authenticator app,
    audited (`bastionos.audit.installation.settings_changed/v1`). Shown in
    the console's Settings, section "Installation", for those who hold the
    right.
- **Customer-owned, shared OpenBao** (settled by the architecture lead).
  `openbao_seal_allowed` stays off, so the second choice is unavailable,
  and the full freeze already stops every secret checkout. Revoking the
  bastion's AppRole secret ID (option C) is left out: every control-plane
  replica re-logs in on its own, and only the customer's OpenBao
  administrators can issue a new secret ID. It would lock the bastion out
  in a way BastionOS cannot undo. The operations guide describes how the
  customer's administrators can revoke the bastion's role by hand if they
  want to.
- **Sealing does not block the freeze.** The installation is frozen first.
  If OpenBao refuses to seal (missing right, unreachable), the answer and
  the `panic.frozen` event say so, and the freeze holds.
- **Unsealing from the panic page.** When OpenBao is sealed, the State tab
  shows it and offers a form to enter OpenBao's own unseal keys, one at a
  time, with the progress OpenBao reports (`sys/unseal`). Each key goes
  straight to OpenBao and is never stored or logged. Any user holding
  `installation:panic:read` or a lift key may use the form: OpenBao's
  `sys/unseal` asks for no token anyway, and the keys themselves are the
  protection. Each attempt is audited, without the key. With few
  administrators, nobody has to reach the OpenBao servers to recover.
- **While OpenBao is sealed** nothing that needs a secret works: connections
  with a stored credential, replays of recordings, signing of audit
  checkpoints (verification reports `stale` meanwhile, ADR-0054). The
  console, sign-in and the lift do not need OpenBao.

## Consequences

- A migration adds `installation_settings`; the heartbeat answer gains
  `loss_limit_seconds`, which older gateways ignore.
- The full freeze request gains `openbao: "keep" | "seal"` (default
  `keep`); `GET /panic` reports whether OpenBao is sealed and its unseal
  progress; `POST /panic/openbao/unseal` sends one unseal key.
- The local "frozen" flag of item (b) is not built for now: with no push
  channel it only guards against a compromised control plane answering
  "allowed", a case the sealed OpenBao already covers for secrets.

## Implementation notes (2026-11-20)

Found while building it:

- **Second factors kept in OpenBao.** With `BASTION_MFA_SEAL=openbao`, a
  sealed OpenBao cannot check a code: nobody could sign in to unseal it or
  to lift the freeze. Sealing is refused on such an installation, and the
  setting cannot be turned on.
- **Clusters.** `sys/seal` seals the active node only, and a standby takes
  over. The control plane seals again whenever a node answers unsealed,
  until none does for a few seconds. Unseal progress is per node, so the
  form suits a single-node OpenBao; a cluster is unsealed on its nodes.
- **`sys/seal` needs `sudo`** besides `update`, and does not exist inside
  a namespace.
- **The control plane's own sweep** of connections no gateway reports
  (`BASTION_CONNECTION_LOST_AFTER`) follows the setting: at least the loss
  limit plus one minute, never when the limit is 0.
- The settings live at `GET`/`PUT /installation/settings`; they cannot be
  changed during a full freeze.

## Screen (2026-12-31)

The choice of what to freeze was only seen after the reason and a click,
and users did not find it. It now stands in the form from the start, greyed
with the reason and a link to the setting when it is unavailable, also when
the control plane has no right to seal. A second click still confirms. The
page says when no key holder could lift a full freeze. The rules of the
server are unchanged.

## The bundled OpenBao, and clusters (2026-12-31)

"Freeze BastionOS and OpenBao" did not work with the bundled OpenBao: its
policy gave no right to seal, only the node asked was sealed, and the page
asked for unseal keys nobody has (the recovery key is discarded at
installation). This replaces the "Clusters" note of 2026-11-20.

Tried on OpenBao 2.7.3, three nodes: `sys/seal` seals only the node that
receives it, active or standby, and answers 204 on a sealed one. The others
go on serving. A single open node, without a quorum, still answers reads. A
sealed node with a static seal stays sealed until it restarts, then opens.

- **Every node is sealed.** The control plane asks each node for its state,
  without a token, and sends `sys/seal` to those that are open. The nodes are
  those the deployment lists (`BASTION_OPENBAO_NODES`, set by the Compose
  files) or those OpenBao lists (`sys/ha-status`). The token therefore goes to
  addresses other than the configured one, always with the same scheme and
  the same certificate checks.
- **"Sealed" is said of the whole.** A node that is open, does not answer or
  cannot be listed makes it `partly_sealed`, with `sealed: false`; the freeze
  then answers `seal_failed` with the number of nodes left.
- **It stays sealed while the freeze lasts.** Every 10 seconds the control
  plane seals again what opened: a node out of reach at the time of the
  freeze, or a host that restarted. The freeze's own audit event says that it
  covers OpenBao, so nothing is added to the database. With its last token
  expired (an hour), the control plane can no longer seal a lone node; no
  other BastionOS token reads from it then either.
- **The bundled OpenBao gets the right to seal** from its bootstrap, at each
  start of the stack, so an installation in place has it after its upgrade.
  It serves BastionOS alone. The setting stays off until an administrator
  turns it on: opening again needs access to the hosts.
- **Opening the bundled OpenBao again** is a command on each host, the witness
  included, after the lift: `sudo bastionos unseal`. It restarts OpenBao,
  which opens with the key already on that host. Left out: opening from the
  console (a compromised control plane could undo the seal, which is what
  sealing guards against), and handing out recovery keys (existing
  installations have none, and they would be one more secret to lose). Whoever
  holds root on a host can open its OpenBao, as before: sealing protects the
  secrets from BastionOS and its accounts, not from the host.
- **An external OpenBao** opens with its own unseal keys, on its servers or
  from the page, which now sends each key to every sealed node.

`scripts/openbao-seal-test.sh` plays it on real containers: one host, three
hosts, an external cluster.
