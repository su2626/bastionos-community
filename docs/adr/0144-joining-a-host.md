# ADR-0144: Joining a host from the console

- Status: Accepted (design approved by the product owner, 2026-12-18)
- Date: 2026-12-18
- Builds on: [ADR-0143](0143-active-passive-and-active-active.md) (leases,
  standby, `BASTION_NODE`), [ADR-0098](0098-community-core-and-enterprise-build.md)
  (Enterprise Standard and Ultimate)

## Context

The product owner asked (2026-12-18) for high availability deployed "in
one click" from the console. The approved design: two full hosts and a
small witness, a high-availability page under Console > Installation, one
command pasted on each new host, everything else from the browser; shared
services either installed and replicated by BastionOS or the customer's
own; a virtual IP held by keepalived on the full hosts. This ADR is its
first step: how a new host joins without anyone copying
`deploy/compose/.secrets` by hand ([HA-TWO-HOSTS](../deployment/HA-TWO-HOSTS.md)).

The console cannot install anything on a bare machine: one command on the
new host is the minimum. The shared files (SSH host key, listener
certificates, internal CA and certificates, MFA seed key, OpenBao and S3
credentials, PostgreSQL password) live on the first host only, where no
service but the `bastionos` command reads them all.

## Decision

1. **The shared files.** `bastionos apply` (and so `upgrade`) on an
   Enterprise host with `BASTION_HA_HOSTS=yes` pipes a tar of `.env` and
   `.secrets/` to `service ha publish` in the control plane, which stores
   it in OpenBao KV at `orgs/<system organization>/installation/ha-bundle`
   with its AppRole (a path its policy already covers), with the version.
   Only `.env` and `.secrets/` entries are accepted, 4 MiB at most. Each
   apply updates them.
2. **Join tokens.** An administrator holding `installation:ha:manage`
   creates a token in the console, after a second factor: 256 random bits
   (`bosj_` + base64url), valid 15 minutes, for one host, for a role
   (`full` or `witness`) and a node name. Only its SHA-256 is stored. The
   console shows the command once:
   `curl -fsSL …/install.sh | sudo bash -s join https://bastion.example.com bosj_…`.
3. **Pairing.** The new host generates an X25519 key pair and calls
   `POST /api/v1/ha/join` with the token and its public key; the
   token is spent at once. Both sides show the same six-digit **pairing
   code**, derived from the token and the public key. The administrator
   compares it and clicks Accept in the console (second factor again).
   Without it, a stolen token gets nothing.
4. **Delivery.** Once accepted, the host's next poll
   (`POST /api/v1/ha/join/{id}/bundle`, authenticated by the token) receives
   the tar of `.env` and `.secrets/` encrypted to its public key (X25519,
   HKDF-SHA256, AES-256-CBC then HMAC-SHA256: the `openssl` command alone
   opens it), once; the join then ends. The host writes
   `.secrets`, the `.env` of the first host with its own `BASTION_NODE`,
   and starts on standby (ADR-0143).
5. **Hosts.** Each control plane records its node in `ha_nodes` at start
   and with its lease (name, role, version, last seen). The page lists the
   nodes with their state (active, standby, witness, silent for over a
   minute), the pending joins and their codes.
6. **Editions and audit.** Enterprise build only (the store and the
   pairing are `bastionos-premium`'s, behind `api.Server.HA`); tokens and
   acceptances need `ha-active-passive` (Standard; Ultimate includes it).
   `installation:ha:manage` is given by the installation's administrator
   role and never to an API token. Every step is an `admin.change` audit
   event of the system organization: resource `ha_join`, actions
   `token.create`, `request`, `accept`, `refuse`, `bundle.deliver`
   (the joining host as an anonymous actor with its address); resource
   `ha_node`, action `remove`. Never the token, the key or the files. A
   full freeze refuses new tokens and acceptances (they are console
   changes). The two public endpoints are rate limited per address.
7. **The joining host.** `install.sh join https://<console> bosj_…` needs
   only Docker, curl and openssl 3: it pairs, shows the code, waits up to
   15 minutes for the acceptance, opens the files, installs the version
   the installation runs, writes `BASTION_NODE`, then
   `bastionos join-finish` fetches the Enterprise archive with the
   Community control plane (the license is in the shared PostgreSQL) and
   starts the stack. Only full hosts join for now: a witness is refused
   (`400`) until the step that installs the replicated services.

   Amended 19/12 (security review, G5): the console's command fetches the
   installer of the version the installation runs
   (`bastionos-community/v<version>/deploy/install/install.sh`; a build
   without a release version keeps `bastionos-install/main`), and no
   longer holds the token: `install.sh join https://<console>` asks for
   it on the terminal (or reads `BASTION_JOIN_TOKEN`), and sends it to
   curl on stdin, so it never shows in the process list. The token as an
   argument is still taken, for the consoles of 1.6.0.

## Consequences

- The control plane can read every shared secret of the installation. It
  already reads every account secret; the bundle adds the SSH host key and
  the listener keys.
- Copying `.secrets` by hand stays possible (HA-TWO-HOSTS).
- Next steps: the keepalived container configured from the page, checks
  and "test the failover" (step 2), BastionOS-managed PostgreSQL, OpenBao
  and storage with the witness (step 3).
