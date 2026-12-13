# ADR-0121: Importing the machines of Proxmox VE and VMware vSphere

- Status: Accepted (2026-12-12)
- Date: 2026-12-12
- Builds on: [ADR-0078](0078-module-asset-imports.md) (assets a module
  imports, linked to an item's key), [ADR-0098](0098-community-core-and-enterprise-build.md)
  (editions and the asset cap), [ADR-0119](0119-target-address-guard.md)
  (addresses that are never targets)

## Context

Most self-hosted infrastructures run on Proxmox VE or VMware vSphere.
Typing each virtual machine into BastionOS is the first chore of every new
installation, and the one that makes a home lab or a small team give up.
The premium Infrastructure Discovery module (Enterprise Standard, premium
ADR-0004) already synchronizes Proxmox VE and vCenter: saved sources, a
credential sealed in its own database, syncs on a schedule, automatic
imports, machines that disappear or change followed over time, NetBox and
three clouds.

The product owner asked (2026-12-12) for a one-click import of Proxmox
and VMware machines in Community, standalone ESXi hosts included.

## Decision

### 1. A one-off import in the core, every edition

An administrator holding `assets:write` (or
`installation:organizations:write`) gives the URL of a Proxmox VE cluster
or node, of a vCenter or of a standalone ESXi host, and a credential. The
control plane reads the machines once and shows them; the administrator
ticks, corrects (name, address, platform) and imports them. Nothing about
the hypervisor is stored: no source, no credential, no schedule. The
credential travels with each reading only and is never written, logged or
returned.

What stays with Infrastructure Discovery, and is not added to the core:
saved sources and their sealed credentials, syncs on a schedule,
automatic imports, machines followed as missing or changed between syncs,
NetBox and the clouds, and inventories above 5,000 machines.

### 2. Reading

- **Proxmox VE**: an API token (`user@realm!name` and its secret; the
  `PVEAuditor` role is enough). `/cluster/resources` lists VMs and
  containers (templates left out); each guest's configuration gives the
  platform (`ostype`) and the static address (`ipconfig0` of cloud-init,
  `net0` of a container); else, while it runs, the address the QEMU guest
  agent or the container reports, IPv4 first. Passwords are not taken.
- **VMware vSphere**: a user and its password (the Read-only role is
  enough) on the SOAP API (`/sdk`) that vCenter and ESXi both serve, so
  one reader covers both: a container view of every `VirtualMachine`, read
  by pages of 500 with `RetrievePropertiesEx`; templates left out; the
  address and family VMware Tools report; the session closed at the end.
  The REST API (`/api`) is vCenter-only and is not used.
- The platform is guessed (Windows, macOS, network devices, Unix, else
  Linux) and can be changed before the import. At most 5,000 machines
  (`HYPERVISOR_TOO_MANY_MACHINES`).

### 3. The connection is the administrator's, and guarded

The URL is https only (`/` or `/sdk` as path, no user, query or fragment).
Each connection goes through the target guard of ADR-0119, installed in
the control plane from its own configuration: loopback, unspecified,
link-local (cloud metadata) and multicast addresses are refused on the
address actually dialled, as are the services of the stack the control
plane is configured with (`BASTION_DATABASE_URL`, `BASTION_OPENBAO_ADDR`,
`BASTION_NATS_URL`, `BASTION_VALKEY_URL`, `BASTION_S3_ENDPOINT`,
`BASTION_DEPENDENCIES`) and `BASTION_TARGET_DENY`. No redirect is
followed and no proxy of the environment is used, so the credential stays
with the host given. Answers are bounded (32 MiB), a reading is bounded
(2 minutes), and a failure is a code (`HYPERVISOR_UNREACHABLE`,
`HYPERVISOR_TLS_FAILED`, `HYPERVISOR_UNAUTHORIZED`,
`HYPERVISOR_BAD_RESPONSE`, `HYPERVISOR_ADDRESS_FORBIDDEN`,
`HYPERVISOR_INVALID`), never what the hypervisor answered. Addresses found
on guests that the guard of ADR-0119 refuses are dropped.

### 4. Self-signed certificates

A fresh Proxmox VE node or ESXi host presents a self-signed certificate.
TLS is never skipped: the certificate is verified against the system's
roots and the PEM certificates given, or pinned. When it is not trusted,
the control plane reads what the hypervisor presents on a separate
connection that sends nothing, and the console shows its SHA-256
fingerprint, subject, issuer, names and expiry. An administrator who
compares the fingerprint and accepts it reads again with
`fingerprint`: that exact certificate is then trusted, whatever its chain
and names, for that reading and import only.

### 5. Import

`POST /orgs/{orgId}/hypervisor-imports` takes up to 500 machines (the
console sends more in batches), each with its key, name, address,
platform and description, and a folder, zone and tags for all. Each
machine is imported in its own transaction through the path of ADR-0078:
the asset is linked to the machine's key (migration 0090 lets
`module_assets.module` be `proxmox` or `vmware` besides
`infrastructure-discovery`), so importing the same machine again updates
its asset's name, address and description and never creates a second one;
the folder, platform, protocols, tags, zone, status and accounts stay as
administrators left them. Keys name the hypervisor and the machine
(`proxmox/cluster/<name>/qemu/101`, `proxmox/node/<name>/lxc/105`,
`vmware/<vCenter instance UUID>/<VM instance UUID>`), so that two nodes of
one cluster give the same keys.

A machine refused (`ASSET_NAME_TAKEN`, `VALIDATION_FAILED` for an address
ADR-0119 refuses, `NOT_FOUND` for a folder or zone gone, `EDITION_REQUIRED`
for a platform the edition does not open) does not stop the others. The
asset cap of the edition (ADR-0098) is asked for each new asset, in its
transaction; once it refuses (`ASSET_LIMIT_REACHED`), the rest answer
`NOT_TRIED`. Community has no cap. An organization that is read-only
(ADR-0116) or a frozen installation refuses both operations, as every
change.

The preview marks each machine imported before (with its asset) and those
whose name another asset already carries; the console ticks at first the
machines with an address and a free name.

### 6. Audit

Each reading records an `admin.change` event `hypervisor_import`/`read`
with the kind, the host and the number of machines, or the failure's code
(outcome `failure`); never the credential. Each asset created or updated
records the usual asset event with `module` (`proxmox`, `vmware`) and
`external_key`.

### 7. Test lab

`deploy/compose/compose.lab-hypervisors.yaml` and
`scripts/lab-hypervisors.sh` add three simulated hypervisors beside a
Compose stack: `proxmox-sim` (a two-node cluster with VMs, containers, a
template, static, agent and DHCP addresses; `deploy/lab/hypervisors`), and
the govmomi simulator (`vmware/vcsim`) as a vCenter and as a standalone
ESXi host. Each presents a self-signed certificate. Development and tests
only.

## Consequences

- A Community installation fills its inventory from Proxmox or vSphere in
  a minute; keeping it in step over time stays a reason to take
  Infrastructure Discovery.
- The control plane now opens outbound connections chosen by an
  administrator. They are limited by the target guard, https and the
  bounds above; an operator who wants none can deny the networks with
  `BASTION_TARGET_DENY` or the host's firewall.
- A machine imported from both this import and Infrastructure Discovery
  has two keys: the second import meets the first asset's name and is
  refused (`ASSET_NAME_TAKEN`), never duplicated silently.
- Acceptance: readings of the simulators and of fakes in
  `internal/hypervisor`; preview, pinning, import, update on re-import,
  refusals one by one, rights and audit in
  `internal/service/hypervisorimport_test.go`; the console's flow in
  `web/src/pages/HypervisorImport.test.tsx`.
