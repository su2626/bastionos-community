# ADR-0018: Bundled or customer-managed OpenBao

- Status: Accepted (requirement from the product owner, 2026-11-17)
- Date: 2026-11-17
- Extends: [ADR-0007](0007-openbao.md)

## Context
Many organizations already operate an OpenBao cluster, with its own PKI,
namespaces, mount layout, auth methods, audit devices and on-call. They will
not run a second vault for BastionOS, and their security team will not hand
over a root token. ADR-0007 makes OpenBao mandatory but assumes a dedicated,
BastionOS-shaped deployment.

## Decision
BastionOS supports two OpenBao modes through one set of settings
(`BASTION_OPENBAO_*`, Helm `externalServices.openbao`):

| Mode | Where | Use |
|---|---|---|
| Bundled | Compose only, dev mode, plain HTTP with explicit `BASTION_OPENBAO_ALLOW_HTTP=true` | Development and evaluation |
| External | Compose override `compose.external-openbao.yaml`, Helm (only mode) | Production: the customer's existing OpenBao, or one deployed separately from the official OpenBao chart |

Requirements for the external mode:
- **TLS always.** `https://` is mandatory; the server certificate is verified
  against system roots plus an optional private CA bundle
  (`BASTION_OPENBAO_CA_FILE`, Helm `caSecret`), with an optional server name
  override. TLS 1.2 minimum. Redirects are never followed.
- **Fits the existing layout.** OpenBao namespace, auth mount, KV v2 mount and
  Transit mount are configurable (defaults `bastionos-kv`,
  `bastionos-transit`). BastionOS never assumes `secret/` or `transit/`.
- **Least privilege, no root token.** Each component authenticates with its
  own machine identity (Kubernetes auth in Helm, AppRole in Compose; JWT and
  TLS certificate auth accepted). BastionOS ships the policies (HCL) it needs,
  parameterized by mount paths, for the customer's team to review and apply.
  BastionOS never creates mounts, auth methods or policies itself.
- **Preflight (P1).** A `controlplane openbao check` command verifies
  reachability, TLS, login, and the exact capabilities on each path (via
  `sys/capabilities-self`), and reports what is missing without printing any
  secret.
- **Shared-cluster hygiene.** All BastionOS secrets live under its own mounts
  or namespace; audit correlation uses request IDs; a BastionOS outage or
  upgrade never requires changes outside those paths.
- **Same outage behaviour** as ADR-0007: new credential-requiring sessions
  fail closed, established sessions continue.

## Alternatives considered
- Bundle a production OpenBao in the Helm chart: duplicates the customer's
  vault, and makes BastionOS responsible for unseal, HA and backup of a
  security-critical system it does not own. Customers without OpenBao install
  the official OpenBao chart.
- Let BastionOS configure OpenBao itself with an admin token: unacceptable on
  a shared cluster; a compromised BastionOS would own the whole vault.
- HashiCorp Vault (API-compatible): not in scope; see ADR-0007 (licence). The
  client may work against it, but it is not tested or supported.

## Consequences
- P0: settings, TLS/CA handling and health check implemented; Compose override
  and Helm values provided; tested against a separate TLS OpenBao.
- P1 (EP-SEC-01, EP-SEC-04): machine auth, policy bundle, preflight command,
  integration tests against a non-dev OpenBao with a private CA, a namespace
  and non-default mounts. Implemented 2026-11-17, see
  [OPENBAO](../integrations/OPENBAO.md). The preflight also refuses a token
  with root capabilities. In Helm, only Kubernetes and JWT auth are offered
  (one ServiceAccount per component); AppRole and certificates are for
  Compose and VM installs.
