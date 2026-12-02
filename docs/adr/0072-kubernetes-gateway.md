# ADR-0072: Kubernetes clusters through the database gateway, with kubectl

- Status: Accepted (2026-11-20);
  amended by [ADR-0084](0084-kubernetes-stream-recording.md), which records
  the streams of `exec` and `attach`
- Date: 2026-11-20
- Builds on: [ADR-0032](0032-postgresql-gateway.md) (connection tokens),
  [ADR-0034](0034-command-policies.md) (command policies),
  [ADR-0049](0049-database-gateway-replicas.md) (no unrecorded statement)
- Amends: the architecture's separate "Kubernetes gateway"
  (docs/architecture/ARCHITECTURE.md)

## Context

P3 brings Kubernetes to BastionOS (JUMPSERVER-PARITY: "Kubernetes (kubectl,
web)"). Administrators reach clusters with `kubectl`, Lens, k9s and CI tools,
all of which speak the Kubernetes API: HTTPS requests, some of them long
(watches) or upgraded to a stream (`exec`, `attach`, `port-forward`). The
API server authenticates with a bearer token, a client certificate or an
identity provider; it authorizes with RBAC.

What BastionOS must add is what it adds for databases: no cluster credential
on the user's machine, an access decision per user and account, a record of
each request before the cluster sees it, command policies, termination.

## Decision

1. **In the database gateway.** It already redeems connection tokens,
   decides with the control plane, unwraps credentials from OpenBao, records
   before relaying (fail closed) and holds TLS listeners. A Kubernetes
   listener (`BASTION_DB_KUBERNETES_ADDR`, `:16443`, the same certificate)
   is one more protocol of it, rather than a new service with its own image,
   identity and deployment. The architecture's "Kubernetes gateway" is this
   listener.
2. **Assets and accounts.** An asset offers the protocol `kubernetes` (port
   6443; built-in platform Kubernetes) at the API server's address. Its
   accounts have the new credential type `token`: a bearer token, typically a
   service account's, and the PEM certificate of the cluster's authority
   (`ca.crt` of the service account's secret). Both are kept in OpenBao like
   any secret. The gateway verifies the API server's certificate against
   that authority, or the system's roots when none is given, for the asset's
   address; there is no unverified mode. What the account may do is the
   cluster's RBAC for that service account.
3. **kubectl with a kubeconfig.** The console's databases page lists the
   cluster accounts the user may open with the databases, and issues a
   connection token (ADR-0032: `bdt_`, 1 to 24 hours, listed and
   revocable) shown once inside a kubeconfig to download: the server is
   `https://<public host>:<port>/clusters/<user#account@asset>` (the path
   names the target as the database gateways' user name does; it must match
   the token), the user's token is the connection token, and the gateway's
   certificate authority is included when the control plane knows it
   (`BASTION_DB_PUBLIC_CA_FILE`; Helm `dbGateway.service.publicCAConfigMap`).
   kubectl keeps the path prefix for every request. A token the control
   plane refused is answered without asking it again for 10 seconds, since
   kubectl and controllers retry at once.
4. **A connection is a run of requests.** The first request with a token
   from an address is decided and audited like any connection; the
   following ones from the same token and address go on that connection
   until it has been idle for 5 minutes, its access ends, or an
   administrator ends it (the next request then opens a new, newly decided
   connection). Heartbeats report it as for databases. When it ends, the
   requests still open on it, watches and `exec` streams among them, are
   closed.
5. **Each request is recorded before the cluster sees it**, as a command of
   the connection (new source `kubernetes`), in a kubectl-like form, the
   names quoted as shell words:
   `get pods -n prod`, `delete deployments/web -n prod`,
   `exec pods/web-1 -n prod -c app -- sh -c 'id'`, `get --raw /healthz`.
   Bodies (manifests, patches) are not recorded: they may hold secrets.
   Credentials written on the line (`--token=...`, `Authorization: Bearer
   ...`, `PASSWORD=...`) are recorded as `***`, as for SSH command lines;
   policies read the line before that.
   A request that cannot be recorded is answered 503 and never reaches the
   cluster. Watches are recorded once, when they start.
6. **Command policies** (ADR-0034) read that form; the command of an `exec`
   is also read as a shell command line, so that a policy refusing `rm -rf`
   over SSH refuses it in a pod too. A refused request is answered 403 with
   a Kubernetes `Status` naming the policy.
7. **What is refused**, whatever RBAC allows: `port-forward` and the API
   server's `proxy` subresources and `/api/v1/.../proxy` paths (tunnels the
   gateway cannot record), and any request carrying `Impersonate-*` headers.
   `exec` and `attach` are allowed and recorded with their command; what
   crosses the stream is not recorded.
8. **The user's token never reaches the cluster**: the gateway replaces the
   `Authorization` header with the account's token and drops the client's
   other credentials.

## Consequences

- No cluster credential leaves BastionOS; a stolen kubeconfig holds a
  connection token, revocable, short-lived, bound to one account, and used
  from wherever it is used with a new decision per connection.
- The records say who did what in which namespace, like a kubectl audit
  log, without the manifests. The streams of `exec` and `attach` are not
  recorded yet: a later change can record them like SSH sessions.
- `port-forward` is unavailable through BastionOS; users who need it use
  the SSH gateway's port forwarding to a host of the cluster, which is
  recorded as a channel.
- A web console for Kubernetes (pods, logs, a shell in a pod) is not part
  of this decision.

## Alternatives

- **Impersonation** (a BastionOS identity in the cluster, `Impersonate-User`
  per user): it needs one cluster role able to impersonate everyone, and
  RBAC written for BastionOS users rather than the accounts the inventory
  already manages. Accounts keep one model for every protocol.
- **A separate service**: an image, an mTLS identity, Compose and Helm
  workloads for what is one more listener.
- **Client certificates issued per user**: kubeconfigs that cannot be
  revoked before they expire without a cluster-side mechanism.
