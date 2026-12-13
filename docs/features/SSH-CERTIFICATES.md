# SSH certificates

Status: **implemented** (Community, 1.5.9). Decision:
[ADR-0120](../adr/0120-ephemeral-ssh-certificates.md).

An SSH account of type **certificate** holds no secret. For each
connection, OpenBao makes a throwaway Ed25519 key and signs it for that
account's user name only, valid 5 minutes. The server accepts it because
it trusts the organization's SSH authority, whose private key never leaves
OpenBao.

## 1. Set up the authority (once per organization)

On an SSH asset's page, **SSH certificates** → **create the SSH
authority** (needs `assets:write`). API: `POST /api/v1/orgs/{org}/ssh-ca`;
`GET` reads it (public key, SHA-256 fingerprint, setup script). Creating it
again changes nothing. The creation is audited
(`organization.create_ssh_ca`).

Needs OpenBao's SSH engine mounted at `bastionos-ssh`
(`BASTION_OPENBAO_SSH_MOUNT`, Helm `externalServices.openbao.sshMount`):
the bundled OpenBao mounts it; for your own OpenBao see
[OPENBAO](../integrations/OPENBAO.md) §2. Without it the panel says
"unavailable" and certificate accounts of SSH assets are refused.

## 2. Prepare each server (once, as root)

The panel gives three commands for the same script:

```sh
# By the network (the server must trust the bastion's HTTPS certificate)
curl -fsSL https://bastion.example.com/api/v1/ssh-ca/<org-id>/setup.sh | sudo sh

# Without network to the bastion: paste the whole block shown in the console
sudo sh <<'BASTIONOS_SSH_CA'
…
BASTIONOS_SSH_CA
```

For many servers, save the script as `bastionos-ssh-ca.sh` next to the
playbook the console shows:

```yaml
- hosts: all
  become: true
  tasks:
    - name: Trust the BastionOS SSH authority
      ansible.builtin.script: bastionos-ssh-ca.sh
```

The script:

- needs root and OpenSSH's `sshd`; checks the current configuration with
  `sshd -t` first;
- adds the authority's key, once, to the file `TrustedUserCAKeys` already
  names, or to `/etc/ssh/bastionos_ca.pub`;
- declares that file in `/etc/ssh/sshd_config.d/00-bastionos.conf`, or at
  the top of `sshd_config` when it has no `Include` (saved first as
  `sshd_config.bastionos.bak`, put back if `sshd -t` fails);
- warns when `PubkeyAuthentication no` or an `AuthorizedPrincipalsFile` would
  stop certificates;
- reloads sshd (systemd, OpenRC, `service` or its PID file) and prints the
  authority's fingerprint, to compare with the console's.

Running it again is safe. `BASTIONOS_SSHD_CONFIG` names another
`sshd_config`. Tested by `scripts/ssh-cert-lab.sh` on Debian 12, Ubuntu
24.04, Rocky Linux 9 and Alpine 3.21; any OpenSSH from 5.4 works.

To revoke BastionOS on a server, remove the line from the file and reload
sshd.

## 3. Accounts

Give the server's accounts (`root`, `deploy`…) the credential type
**certificate**, with no password. A password can be added for a server
that asks for one after the key (`AuthenticationMethods publickey,password`):
it is sent only once the server has accepted the certificate, never alone. Connections then work as with any account:
SSH clients (`user#account@asset`), the web terminal, jump hosts, SFTP.

Each certificate:

| Field | Value |
|---|---|
| Type | user |
| Principals | the account's user name, only |
| Key ID | `bastionos:<BastionOS user>:<connection id>`, written by sshd in the server's log |
| Validity | 5 minutes (15 at most) |
| Extensions | `permit-pty`, `permit-port-forwarding` (jump hosts) |
| Critical options | none |

The control plane issues it after the policy, the approvals and the freeze
checks, wrapped for 60 seconds; only the gateway unwraps it, and checks
every field above before using it.

## 4. Refusals

| Reason | When |
|---|---|
| `ssh_authority_missing` | The organization has no SSH authority yet (`jump_unavailable` for a jump host's account) |
| `credential_unavailable` | OpenBao, or its SSH mount, does not answer |
| `certificate_unsupported` | The account's user name cannot be a principal |
| `gateway_outdated` | The gateway is older than 1.5.9 |

A frozen organization, user or asset, the full freeze, and a sealed OpenBao
all refuse before any certificate is issued. Open connections are not
affected by sealing; certificates already issued expire within 5 minutes.

## 5. Tests

- `libs/go/platform/openbao`: the certificate checks; against a real
  OpenBao with `BASTION_TEST_OPENBAO_ADDR` and `BASTION_TEST_OPENBAO_TOKEN`.
- `services/ssh-gateway/internal/proxy`: sign-in on a server that trusts
  only the authority, and the refusals.
- `scripts/ssh-cert-lab.sh`: the lab described in ADR-0120 §5, in CI.
