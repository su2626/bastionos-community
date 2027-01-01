# Getting started with BastionOS

This guide is for the administrators who install and run the bastion. The
people who connect through it should read [CONNECTING](CONNECTING.md).

It goes from an empty host to a first recorded connection, then points to
the reference documents for each subject.

## 1. Choose an installation

| Installation | For | Read |
|---|---|---|
| Installer, one host | trials, small sites | §2 |
| Docker Compose from a checkout | development | §2.1 |
| Helm, Kubernetes | production, high availability | §3 |
| Air-gapped host | sites without Internet access | [ADR-0066](../adr/0066-air-gapped-bundle.md), `deploy/airgap/README.md` |

Every installation needs PostgreSQL, OpenBao, Valkey (or Redis), NATS
JetStream and an S3 object store. Compose starts them for you. Helm uses
the ones you already run (`externalServices`).

## 2. The installer

Requirements: Docker with Compose 2.24 or later, openssl, and a registry
token that can read the images (`read:packages`) while they are private.

```sh
curl -fsSL https://raw.githubusercontent.com/su2626/bastionos-install/main/install.sh | sudo bash -s 1.4.0
```

It installs in `/var/dck/bastionos` (`--dir` to change) only what a host
needs: the Compose files, the OpenBao configuration, the operating scripts
and the `bastionos` command, never the source code
([ADR-0095](../adr/0095-one-line-installer.md)). It asks first for the
address of the bastion, the name users type (for example
`bastion.example.com`, which must point to this host), and how its HTTPS
certificate is obtained ([ADR-0096](../adr/0096-console-address-and-https.md)):

| Choice | When | What it needs |
|---|---|---|
| Let's Encrypt | the host is reachable from the Internet | ports 80 and 443 open, an e-mail address; renewed automatically |
| Let's Encrypt through DNS | the host is not exposed | your DNS provider's code and API variables ([list](https://go-acme.github.io/lego/dns/)) |
| Your certificate | internal PKI or a certificate authority | the PEM chain and its unencrypted key; `bastionos certificate <crt> <key>` replaces it later |
| Self-signed | a trial | nothing; browsers warn and may refuse security keys |
| Existing reverse proxy | nginx, Nginx Proxy Manager, Traefik already carry the certificate | the console URL; the proxy forwards to the console port with WebSockets (`/terminal/ws`, `/sql/ws`) |

The console then answers on `https://<address>`: that address is also the
one passkeys and single sign-on redirects use. It then asks for the ports,
the OpenBao to use (bundled, or yours: address, CA, one AppRole per
component) and the demonstration directory, starts
the stack, checks its health and prints the first administrator's
password.

```sh
bastionos status            # services, health, certificates about to expire
bastionos upgrade 1.5.0     # backup first, then the new bundle and images
bastionos backup            # ADR-0055; keep the passphrase in a vault
bastionos upgrade --edition enterprise   # after importing an Enterprise license (ADR-0098)
```

An Enterprise license is imported in the console (*Settings > License*);
`bastionos upgrade --edition enterprise` then fetches the signed
Enterprise archive of the installed version from the Control Center,
swaps the control plane, keeping every row, and starts the premium
modules the license names (ADR-0117). After importing another license
(more modules, another edition), run `bastionos apply`. Without Internet access,
download the three files of the release from the customer portal into a
folder and add `--bundle <folder>`. `--edition community` goes back; no data
is deleted.

The same line run again upgrades. Without Internet access, give it the
air-gapped bundle: `install.sh --bundle bastionos-airgap-1.4.0-linux-amd64.tar --pubkey release.pub`.
Answers can be set in the environment for an unattended install (see the
header of `deploy/install/bastionos`).

### 2.1 From a checkout

Requirements: Docker with Compose v2, and Go 1.27 and Node.js 22 to build
from a checkout.

```sh
make up            # builds the images, writes the secrets, starts the stack
```

The console answers on `http://127.0.0.1:8081`, the API on port 8080,
SSH on 2222, PostgreSQL on 15432 and MySQL on 13306. Every published port
can be moved, for example `BASTION_SSH_PORT=2223 make up`. The header of
`deploy/compose/compose.yaml` lists them, with `BASTION_BIND_ADDR`.

`./scripts/dev-secrets.sh` writes random passwords to
`deploy/compose/.secrets/`. Run it again after each update: it adds the
new secrets and keeps the others.

> The bundled OpenBao unseals itself with a key kept next to its data
> (ADR-0051). That is fine for a trial, never for production: connect
> your own OpenBao with `compose.external-openbao.yaml`
> ([DEPLOYMENT-AND-HA](../deployment/DEPLOYMENT-AND-HA.md), "Using an
> existing OpenBao").

Browsers keep the session cookie only over HTTPS or on `localhost`. To
open the console from another machine, put TLS in front of it.

## 3. Helm

```sh
helm install bastion deploy/helm/bastionos -f my-values.yaml
```

Start from `deploy/helm/bastionos/ci/full-values.yaml`. The chart refuses
values that would run a container as root, and it never deploys OpenBao.
Migrations run in a `pre-upgrade` hook. SSH and database gateways have
their own L4 Services and scale apart from the control plane. Replicas,
PDBs, anti-affinity and NetworkPolicies are described in
[DEPLOYMENT-AND-HA](../deployment/DEPLOYMENT-AND-HA.md).

## 4. The first administrator

The first administrator is created on the server, never from the
network:

```sh
printf '%s\n' "$PASSWORD" | docker compose -f deploy/compose/compose.yaml \
  exec -T controlplane service admin set-password --username admin
```

With Helm, run `service admin set-password --username admin
--password-file …` in a control-plane pod (the images install their
executable as `service`). The same command is the
break-glass: it re-enables and unlocks the account and ends its sessions.
`admin reset-mfa` removes a lost authenticator
([LOCAL-AUTHENTICATION](../features/LOCAL-AUTHENTICATION.md) §4).

Sign in, then set up a second factor in **Settings**. A banner reminds
every administrator who has none.

## 5. Organizations, users and sign-in

- **Organizations** (`/admin/organizations`): each one has its own users,
  assets, rules and audit. A user can belong to several, with one role in
  each.
- **Users** and **Groups**: create them by hand, or sync them from LDAP or
  Active Directory in **Directories**.
- **Second factor**: every user must set one up at their first sign-in,
  and SSH sign-ins are refused until they have
  (`BASTION_MFA_REQUIRE_USERS`, on by default; `false` keeps the
  requirement to administrators, [ADR-0089](../adr/0089-second-factor-for-every-user.md)).
- **Identity providers**: OIDC and SAML single sign-on. With `mfa:
  provider`, the provider's sign-in stands for the second factor and
  BastionOS asks nothing more, for example with a Keycloak that already
  has one. With `mfa: local`, BastionOS asks for its own.
- **Roles**: predefined roles (administrator, operator, access manager,
  auditor, supervisor, responder) or roles made of checked permissions.
  **Supervision** attaches supervisors to teams.

Reference: [IAM-SSO-AD-SYNC](../features/IAM-SSO-AD-SYNC.md),
[MFA](../features/MFA.md).

## 6. Assets and accounts

1. **Assets** (`/admin/assets`): the servers, databases, desktops,
   Kubernetes clusters and network devices, in a searchable tree of
   nodes. Import many at once; **import from Proxmox or VMware** reads
   the VMs and containers of a Proxmox VE cluster, a vCenter or an ESXi
   host once and creates their assets, in every edition
   ([ADR-0121](../adr/0121-hypervisor-import.md)). The premium
   Infrastructure Discovery keeps them in step over time, from NetBox,
   Proxmox, vCenter or a cloud.
2. **Accounts** (`/admin/accounts`): the accounts the bastion signs in
   with on each asset. Their password or key is written to OpenBao and can
   never be read back from the console. Rotate it by hand, or on a
   schedule with the premium Secrets Autopilot.
3. **Zones**, **Site gateways** and **External access portals**: for assets in
   another network, and for contractors who connect from outside
   ([DEPLOYMENT-AND-HA](../deployment/DEPLOYMENT-AND-HA.md)).

Reference: [INVENTORY](../features/INVENTORY.md),
[ACCOUNT-SECRETS](../features/ACCOUNT-SECRETS.md),
[PASSWORD-ROTATION](../features/PASSWORD-ROTATION.md).

## 7. Who may connect to what

Nothing is allowed until a rule allows it.

- **Access rules** (`/admin/policies`): users or groups, accounts or
  nodes, actions (`connect`, `upload`, `download`; on desktops the
  clipboard follows `upload` and `download`), hours and source addresses.
  A deny wins over an allow.
- **Command rules** (`/admin/command-policies`): exact text, contains or
  regular expression, with the action alert, block or review. A reviewed
  command waits for a reviewer in **Command reviews**.

Open **Terminal** as a user the rule allows, and connect: the session
appears in **Sessions**, its commands in **Commands**.

Reference: [ACCESS-POLICIES](../features/ACCESS-POLICIES.md),
[COMMAND-POLICIES](../features/COMMAND-POLICIES.md).

## 8. Audit

- **Audit log**: every sign-in, change and connection, in a signed chain
  that shows any later change. It is kept 400 days by default
  ([AUDIT-RETENTION](../deployment/AUDIT-RETENTION.md)).
- **Sessions**: replay of SSH, Telnet, desktop and Kubernetes sessions;
  live watching and termination.
- **Audit export**: to Loki, Elasticsearch, OpenSearch or Syslog over
  TLS ([AUDIT-EXPORT](../integrations/AUDIT-EXPORT.md)).
- Recordings are kept until you set a retention
  ([RECORDING-RETENTION](../deployment/RECORDING-RETENTION.md)), on the
  host or in an S3 bucket of yours
  ([RECORDING-STORAGE](../deployment/RECORDING-STORAGE.md)).

## 9. Premium modules

A license that entitles a module unlocks it. Without one its pages stay
read-only, and the Community core is never limited.

| Module | What it adds |
|---|---|
| Access Workflow | access requests and approval workflows |
| Secrets Autopilot | scheduled rotation of passwords and SSH keys |
| Infrastructure Discovery | imports from NetBox, Proxmox, vCenter, AWS, Azure, GCP |
| Compliance Center | access recertification campaigns, evidence packs |
| Operations & HA | incidents, restore drills, diagnostic bundles |
| Security Intelligence | findings on sign-ins, access decisions and account risks |

Compose: `compose.premium.yaml`. Helm: `premiumModules.<module>`. Each
module has its own database and mTLS certificate
([DEPLOYMENT-AND-HA](../deployment/DEPLOYMENT-AND-HA.md), "Premium
modules").

## 10. Running it

- **Backups**: `./scripts/compose-backup.sh`. The secrets in the backup
  are encrypted with a passphrase: **store that passphrase in a vault,
  away from the backups**. Without it, nobody can restore
  ([BACKUP-RESTORE](../deployment/BACKUP-RESTORE.md)).
- **Upgrades**: migrations first, then the control plane, then the
  gateways ([DEPLOYMENT-AND-HA](../deployment/DEPLOYMENT-AND-HA.md),
  "Upgrades").
- **Panic mode** (`/panic`): cuts every gateway off, or seals OpenBao too.
  Lifting it needs the shared keys you chose.
- **Before changing OpenBao**: run `admin reseal-mfa`.
- **Performance**: [PERFORMANCE-BASELINE](../quality/PERFORMANCE-BASELINE.md).
