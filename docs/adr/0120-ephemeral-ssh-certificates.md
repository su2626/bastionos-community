# ADR-0120: Ephemeral SSH certificates signed by OpenBao

- Status: Accepted (2026-12-12)
- Date: 2026-12-12
- Revisits: [ADR-0085](0085-ssh-key-rotation.md) (SSH certificates were
  declined there "for now")
- Builds on: [ADR-0007](0007-openbao.md) (secrets in OpenBao),
  [ADR-0040](0040-zones-and-jump-hosts.md) (jump hosts),
  [ADR-0046](0046-panic-mode-implementation.md) (freezes, sealing OpenBao),
  [ADR-0090](0090-database-client-certificates.md) (the `certificate`
  credential type for databases)

## Context

An SSH account of an asset holds a password or a private key, kept in
OpenBao and rotated by BastionOS (ADR-0070, ADR-0085). Each server still
holds something long-lived for it: a password hash, or a line in
`authorized_keys`. Rotation works, but it has to reach every server, and a
secret that leaks stays valid until the next rotation.

OpenSSH has trusted certificate authorities since 5.4: a server with
`TrustedUserCAKeys` accepts any key certified by the authority for one of
the account's principals, within its validity. OpenBao's SSH secrets
engine signs such certificates without the authority's private key ever
leaving it. On 2026-12-12 the product owner asked for this mode, for
release 1.5.9, in the Community edition, with a command an administrator
can copy to prepare a server, and a lab that tries it on several Linux
distributions, freezes and a sealed OpenBao included.

## Decision

### 1. One authority per organization

- OpenBao's SSH engine is mounted at `bastionos-ssh`
  (`BASTION_OPENBAO_SSH_MOUNT`; empty turns the mode off). The bundled
  OpenBao mounts it (`max-lease-ttl` 15 min); the installer and the Helm
  chart name it; a customer's OpenBao mounts it as
  `docs/integrations/OPENBAO.md` says.
- Each organization has its own issuer `org-<id>` (Ed25519 key generated
  inside OpenBao) and its own role `org-<id>` bound to it: a server
  prepared for one organization never accepts a certificate of another
  (the lesson of PT-07, isolation between organizations).
- The authority is created on demand, by an administrator with
  `assets:write` (`POST /orgs/{id}/ssh-ca`), and audited
  (`organization.create_ssh_ca`, with its SHA-256 fingerprint). Creating
  it again changes nothing; the role is rewritten each time, so a later
  release can tighten it.
- The control plane's policy gains four optional paths (issue, import an
  issuer, read an issuer, write a role). The gateways need none.

### 2. Preparing a server

- `GET /api/v1/ssh-ca/{org}/setup.sh` serves, without a session, a POSIX
  shell script that holds only the authority's public key (public by
  nature). The console shows three ways to run it, once per server, as
  root:
  - by the network: `curl -fsSL https://<bastion>/api/v1/ssh-ca/<org>/setup.sh | sudo sh`;
  - without network to the bastion: the same script inside a here-document
    to paste in a terminal (`sudo sh <<'BASTIONOS_SSH_CA' … BASTIONOS_SSH_CA`);
  - for many servers: an Ansible playbook (`ansible.builtin.script`) next
    to the downloaded script.
- The script is idempotent: it finds `sshd`, checks the current
  configuration with `sshd -t`, reads the effective `TrustedUserCAKeys`
  (`sshd -T`), adds the key once to that file or to
  `/etc/ssh/bastionos_ca.pub`, declares the file in a drop-in
  `sshd_config.d/00-bastionos.conf` read first (or at the top of
  `sshd_config` when there is no `Include`), puts the previous
  configuration back if `sshd -t` fails, warns when public keys are
  disabled or an `AuthorizedPrincipalsFile` is set, and reloads sshd
  (systemd, OpenRC, `service`, or its PID file).
- Nothing else changes on the server: no account, no password, no
  `authorized_keys`. Removing the line from the file revokes every
  certificate of BastionOS on that server.

### 3. Accounts of type certificate

- The `certificate` credential type (migration 0071, ADR-0090) on an SSH
  asset means "signed by the organization's authority": no secret is
  stored. An optional password can be kept for a server that asks for one
  after the key; it is offered only once the server has accepted the
  certificate, never alone (removing the authority from a server cuts
  BastionOS off, even where the server would take the password).
- For each connection, after the access policy, the approvals and the
  freezes (`panicmode.FreezeReasonTx`, in the same transaction), the
  control plane asks OpenBao to `issue` a fresh Ed25519 key pair and its
  certificate: type user, a single principal (the account's user name),
  key ID `bastionos:<user>:<connection id>` (written in the server's log
  by sshd), extensions `permit-pty` and `permit-port-forwarding` (for jump
  hosts), valid 5 minutes (15 at most), no critical option.
- The answer is response-wrapped (60 s): the control plane hands the
  gateway a single-use token, never the key. The gateway unwraps it and
  checks the certificate before using it: path of the wrapping, type,
  principal equal to the account, key ID, no critical option, only the
  extensions above, validity at most 15 minutes, certifying the key it
  came with.
- The same applies to the account of a jump host (ADR-0040), to the web
  terminal and to the remote desktop's SSH tunnels.
- A gateway announces `ssh_certificates: true`; an older one gets
  `gateway_outdated` instead of a certificate it would not understand.
  Refusals: `ssh_authority_missing` (the organization has no authority;
  `jump_unavailable` for a jump account), `credential_unavailable`
  (OpenBao or its SSH mount unavailable), `certificate_unsupported` (a
  user name that cannot be a principal).

### 4. Freezes and sealing

The certificate is issued only after the freeze check, so a targeted
freeze (organization, user or asset) and the full freeze refuse before any
signature. A sealed OpenBao (the full freeze with `openbao: seal`) signs
nothing: no new connection to a certificate server is possible until it is
unsealed, while open connections keep running as for any account.
Certificates already issued expire within 5 minutes.

### 5. Lab

`scripts/ssh-cert-lab.sh` (`deploy/compose/compose.ssh-cert-lab.yaml`)
starts Debian 12, Ubuntu 24.04, Rocky Linux 9 and Alpine 3.21 servers that
trust nothing, runs the served script on them twice, signs in as root and
deploy through the gateway with certificates only, and checks the
refusals: a server never prepared, a frozen asset, the full freeze, a
sealed OpenBao, and the return once each is lifted. CI runs it after the
gateway's end-to-end test.

## Consequences

- No long-lived secret per SSH account: nothing to rotate, nothing to
  leak beyond 5 minutes, and a single line per server to revoke.
- OpenBao becomes necessary for every new connection to a certificate
  server, as it already is for passwords and keys.
- Servers whose OpenSSH is older than 5.4, or appliances without
  `TrustedUserCAKeys`, keep passwords or keys.
- No revocation list (KRL) for now: the validity is short enough; a lost
  authority is replaced by creating a new organization authority, which a
  later release can offer as a rotation.

## Alternatives considered

- **One authority for the installation**: simpler, but a server of one
  organization would accept another's certificates.
- **Certificates for the users' own keys** (the user signs in on the
  server directly): bypasses the gateway, its recording and its policy.
- **Signing in the gateway** with a key it holds: the gateway would hold a
  long-lived signing key; OpenBao keeps it instead.
- **A long validity reused across connections**: the key ID would no
  longer name one connection, and a leaked certificate would last.
