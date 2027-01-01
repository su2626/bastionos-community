# Compose / Helm / High Availability

Use the same signed OCI images for UI, Control Plane, SSH gateway, SQL gateway, workers and local license verifier. Allow external PostgreSQL, OpenBao HA, Redis/NATS and S3.

Docker Compose: standard single-node installation, explicit data volumes, listener ports for SSH and SQL gateways, environment templates with no real credentials, documented limitations for host-level HA.

Air-gapped hosts: one signed archive per version holds every image, the
Compose files, the chart and the scripts; its `install.sh` verifies it, then
loads the images or pushes them to a private registry
([ADR-0066](../adr/0066-air-gapped-bundle.md),
[`deploy/airgap`](../../deploy/airgap/README.md)).

One-line installation: `curl -fsSL https://raw.githubusercontent.com/su2626/bastionos-install/main/install.sh | sudo bash -s <version>`
installs the stack in `/var/dck/bastionos` from the published images and
the `installer` bundle image, asks its questions (the bastion's address
and its HTTPS certificate: Let's Encrypt, the customer's, self-signed or an
existing reverse proxy, [ADR-0096](../adr/0096-console-address-and-https.md);
OpenBao bundled or existing, premium modules, demonstration directory) and leaves
the `bastionos` command for upgrades and backups
([ADR-0095](../adr/0095-one-line-installer.md),
[GETTING-STARTED §2](../guides/GETTING-STARTED.md)). What follows is what it
does, for an installation by hand.

Image signatures: the installer and `bastionos` check the cosign signature
of the `installer` image and of every BastionOS image they pull, then run
it by digest ([ADR-0094](../adr/0094-published-images-ghcr.md)). The check
runs cosign in a container (`ghcr.io/sigstore/cosign/cosign`, pinned by
digest; `BASTION_COSIGN_IMAGE` names a copy) and needs to reach
`tuf-repo-cdn.sigstore.dev` and `rekor.sigstore.dev`. By hand:
`cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '^https://github[.]com/su2626/bastionos/[.]github/workflows/ci[.]yml@refs/(heads/main|tags/v.*)$' <image>@sha256:…`
(`bastionos-premium` for the premium modules). Images of 1.0.0 are not
signed. `BASTION_SKIP_IMAGE_SIGNATURE=1` skips the check, for a mirror that
does not copy signatures (`cosign copy` does).

Connected hosts: the CI publishes the images on GitHub Container Registry
([ADR-0094](../adr/0094-published-images-ghcr.md)), and
`compose.registry.yaml` runs the stack from them, without the source code:

```sh
# On the host: deploy/ and scripts/ from the same commit or release.
cp deploy/compose/registry.env.example deploy/compose/registry.env   # pin BASTION_VERSION
echo "$TOKEN" | docker login ghcr.io -u <user> --password-stdin       # read:packages, while private
./scripts/dev-secrets.sh
c="docker compose --env-file deploy/compose/registry.env -f deploy/compose/compose.yaml -f deploy/compose/compose.registry.yaml"
$c pull && $c up -d --wait
```

| Image | Tags |
| --- | --- |
| `ghcr.io/su2626/bastionos/{controlplane,ssh-gateway,db-gateway,web,installer}` | `main`, `sha-<12 hex>`, `X.Y.Z`, `X.Y` |
| `ghcr.io/su2626/bastionos-premium/{access-workflow,secrets-autopilot,infrastructure-discovery,compliance-center,operations-ha,security-intelligence}` (private) | same; add `compose.premium.yaml` and `compose.premium-registry.yaml` |

Use the Compose files of the commit or release the images come from: a
`main` image with the files of another commit may miss a setting.

Helm: replicas, HPA, anti-affinity, readiness, PDB, L4 services for native TCP protocols, separate ingress for HTTPS/WSS, and trusted secrets via OpenBao. Scale SSH and SQL relays independently.

Test loss of gateway, control-plane replica, OpenBao leader, PostgreSQL primary, event queue and log export. Active TCP/SSH/SQL sessions are not transparently migrated; draining and reconnection must be documented. Define RPO/RTO per topology and rehearse restore.

## Stopping a gateway

A gateway asked to stop (`SIGTERM`: rolling update, node drain, `docker
compose stop`) drains ([ADR-0059](../adr/0059-gateway-drain.md)): it
leaves its load balancer, takes no new sign-in after
`BASTION_DRAIN_DELAY`, and lets open sessions end for up to
`BASTION_SHUTDOWN_TIMEOUT`; it stops as soon as the last one ends, and
ends those left with reason `gateway_shutdown`. Helm gives the gateways
`drainDelay: 10s`, `shutdownTimeout: 300s` and
`terminationGracePeriodSeconds: 330`; Compose keeps 25 s within a
`stop_grace_period` of 40 s. Keep the grace period above the drain delay
plus the shutdown timeout, or sessions are killed without being recorded
as ended. A second signal stops the gateway at once.

## Backup and restore

Scripted for the Compose stack and documented for production in
[BACKUP-RESTORE](BACKUP-RESTORE.md) ([ADR-0055](../adr/0055-backup-and-restore.md)).

## Several replicas and failure drills

Several replicas are the Enterprise edition's
([ADR-0114](../adr/0114-one-instance-in-community.md)). A Community
installation runs one control plane, one SSH gateway and one database
gateway: each holds its kind's lease while it serves, and a second
instance waits for it (at most two minutes, the time for a stopped
instance's lease to expire) then fails. The Helm chart has one replica of
each by default; with the Enterprise images, set `replicas` above 1.

With the Enterprise images, the license decides how many serve
([ADR-0143](../adr/0143-active-passive-and-active-active.md)):

| License | Several instances of a service |
|---|---|
| Ultimate (`ha-active-active`) | every one serves; spread the load with the Service or your load balancer |
| Standard (`ha-active-passive`) | one is active; the others are on standby: alive (`/healthz` 200), not ready (`/readyz` 503 `standby`), SSH and database ports closed. One takes over at once when the active one stops, within 60 s when it dies |
| Basic, or a lapsed license | one serves; the others fail after two minutes and are restarted, as in Community |

With Helm and a Standard license, set `highAvailability.mode:
active-passive`: an update then replaces the replicas all at once (none
could become Ready while the active one holds the lease), and no
PodDisruptionBudget is made. Leave `active-active` with Ultimate.

- When the license changes so that fewer may serve (Ultimate lapsing, a
  Standard license in its place), the instances that lose their lease step
  down: no new connection, the open sessions go on until they end, then
  the process exits and is restarted on standby or to wait.
- BastionOS manages no virtual IP. Whatever is in front (Kubernetes
  Service, load balancer, keepalived) must follow `/readyz` (port 8080 of
  each service, plain HTTP inside the stack).
- `BASTION_NODE` names the machine a control plane or gateway runs on:
  then the machine whose control plane is active is active as a whole,
  its gateways included. Set it on every service of a machine when the
  services are grouped by machine (Compose on two hosts,
  [HA-TWO-HOSTS](HA-TWO-HOSTS.md)); leave it unset in Kubernetes.

`compose.ha.yaml` (with `compose.enterprise.yaml`) adds a second control plane (same network name as the
first one) and a second SSH gateway (SSH on `BASTION_SSH2_PORT`, 2223).
`scripts/ha-drills.sh` loses each in turn, then PostgreSQL, while
sessions are open; the measured results are in
[FAILURE-DRILLS](../quality/FAILURE-DRILLS.md)
([ADR-0039](../adr/0039-failure-drills-and-lost-gateways.md)).

- `BASTION_CONNECTION_LOST_AFTER` (control plane, default `16m`, `0`
  off, at least `2m`): an open connection no gateway has reported for
  that long is ended as `gateway_lost`. Keep it above the gateways' loss
  limits (`BASTION_SSH_CONTROLPLANE_LOSS_LIMIT`,
  `BASTION_DB_CONTROLPLANE_LOSS_LIMIT`, `15m`); with a loss limit of `0`,
  set it to `0` too. When the loss limit is set in the console (next
  section), the control plane follows it by itself: it waits at least
  that limit plus one minute, and ends nothing when the limit is `0`.
- The web UI resolves the control plane and the SSH gateway at each
  request. With Helm, set `clusterDomain` if the cluster's DNS domain is
  not `cluster.local`.

## Panic mode: gateways cut off, OpenBao sealed

[ADR-0047](../adr/0047-panic-mode-at-the-edges.md). Both settings are in
the console, Settings › Installation, for holders of
`installation:panic:read`; changing them needs
`installation:panic:configure` and a code of the authenticator app.

**Gateway loss limit.** A full or targeted freeze ends an open session at
its next heartbeat (5 s). A gateway that cannot reach the control plane
never hears of the freeze: its sessions last until the loss limit, then
end as `control_plane_lost`. The loss limit is therefore also the longest
a session can survive a freeze. There is no channel from the control
plane to the gateways.

- "Each gateway's own setting" leaves `BASTION_SSH_CONTROLPLANE_LOSS_LIMIT`
  and `BASTION_DB_CONTROLPLANE_LOSS_LIMIT` (15 minutes by default).
- A value set in the console (30 s to 24 h, or never) is sent with every
  heartbeat answer. A gateway applies it within seconds and keeps the last
  value it heard, also while cut off. A gateway that restarts starts from
  its environment variable again until its first answered heartbeat, so
  keep the variables close to the console value.
- Do not go below the time a control-plane failover takes, or a failover
  ends every session (ADR-0039).

**Sealing OpenBao.** With "Allow sealing OpenBao during a full freeze"
on, the full freeze can cover "BastionOS" or "BastionOS and OpenBao",
which also seals OpenBao (`sys/seal`). The second choice always shows,
greyed with the reason when it is unavailable. Sealing is defence in depth:
a frozen control plane already refuses every secret; a sealed OpenBao
refuses them even to a compromised control plane.

- Sealing cuts off everyone who uses that OpenBao. The bundled one serves
  BastionOS alone. For a shared, customer-owned OpenBao leave the setting
  off; its administrators can cut the bastion off by hand
  during an incident: destroy the secret IDs of the BastionOS roles
  (`auth/approle/role/<role>/secret-id-accessor/destroy`) and revoke
  their tokens, then issue new secret IDs afterwards. BastionOS does not
  do it itself: it could not undo it.
- **Every node is sealed**, on one host or three. The page says "sealed" only
  once all are, and "partly sealed" while one is open or does not answer.
  While the freeze lasts, a node that opens (its host restarted, or was out
  of reach) is sealed again within seconds.
- After the lift, nothing that needs a secret works until OpenBao is open
  again: connections with a stored credential, replays, signed audit
  checkpoints (verification reports `stale` meanwhile). The console,
  sign-in and the lift keep working.
  Once it is open, connections come back by themselves, up to about 30
  seconds later: the services sign in to OpenBao again.
- **Opening the bundled OpenBao again.** Lift the freeze, then run
  `sudo bastionos unseal` on every host, the witness included. No key is
  asked: it restarts OpenBao, which opens with the key of the installation.
  Until then, `bastionos apply` and `upgrade` stop and say so.
- **Opening an external OpenBao again** takes its own unseal keys, which are
  not the BastionOS lift keys: keep them at hand. The panic page (State tab)
  takes them one at a time, for holders of `installation:panic:read` and key
  holders, and sends each to every sealed node. Keys are neither stored nor
  logged; each attempt is audited
  (`bastionos.audit.panic.openbao_unseal/v1`). `bao operator unseal` on its
  servers works as usual. With auto-unseal (KMS), a restart opens it.
- **The right to seal.** The bundled OpenBao gives it at each start. On an
  external one, add `sys/seal` and `sys/ha-status` to the control plane's
  policy: `controlplane openbao policy --allow-seal`. A policy rendered before
  1.6.6 lacks `sys/ha-status`: render and apply it again. `sys/seal` is not
  available inside a namespace: such an OpenBao is used without
  `BASTION_OPENBAO_NAMESPACE`. The settings page says when the token lacks
  the right.
- **The nodes of an external cluster** are those OpenBao lists (`api_addr`).
  If the control plane cannot reach those addresses, or does not trust their
  certificate, give others in `BASTION_OPENBAO_NODES`, separated by commas.
  Give them too when `BASTION_OPENBAO_ADDR` is a load balancer: a control
  plane that restarts during the freeze cannot ask a sealed OpenBao for its
  list, and would say "partly sealed".
- Sealing is refused with `BASTION_MFA_SEAL=openbao`, and while any
  authenticator app set up under it remains (its user sets the app up
  again): those second factors would stop working, and nobody could sign
  in to unseal or lift. The settings page says how many are left.
- A seal that fails (missing right, OpenBao unreachable) never undoes the
  freeze: the page and the `panic.freeze_applied` event say so.
- The break-glass command `controlplane admin panic freeze` never seals.
- The container images install every service from one binary at
  `/usr/local/bin/service`, so inside a deployment the break-glass commands
  run as `docker exec <control-plane container> /usr/local/bin/service admin
  panic …` (for example `… panic lift --id … --reason …`). The command prints
  its own usage under the name it was invoked with.

## Using an existing OpenBao

BastionOS connects to an OpenBao your organization already runs (ADR-0018).
It needs an `https://` address, the CA that signs the OpenBao certificate when
it is private, and optionally a namespace and mount paths that fit your
layout. It never needs a root token: your team applies the policies BastionOS
ships and creates one machine role per component.

- Compose: `docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.external-openbao.yaml up -d`,
  with `BASTION_OPENBAO_ADDR` set and the CA in `deploy/compose/.secrets/openbao_ca.pem`.
- Helm: set `externalServices.openbao` (`addr`, `caSecret`, `namespace`,
  `auth`, `kvMount`, `transitMount`); the chart never deploys OpenBao.

## SSH gateway listener

The SSH listener ([SSH-GATEWAY](../features/SSH-GATEWAY.md)) starts when the
gateway has a host key. Every replica uses the same key, so that clients see
one host key behind the load balancer.

- Compose: `scripts/dev-secrets.sh` generates it (`ssh_host_key`, git-ignored).
- Helm: create a Secret and name it in `sshGateway.hostKeySecret`; the chart
  also needs `internalTLS.enabled` and `externalServices.openbao.addr`, and
  refuses to render without them.

  ```sh
  ssh-keygen -t ed25519 -N '' -C bastionos -f ssh_host_key
  kubectl create secret generic bastionos-ssh-host-key --from-file=ssh_host_key
  ```

Rotating the key makes every client warn about a changed host key: announce
the new fingerprint first.

## Site connectors

A site connector ([ADR-0042](../adr/0042-site-connectors.md)) lets the
central SSH gateway reach assets at a site that accepts no inbound
connection: the connector dials out and the gateway uses that link.

**At the central BastionOS.** The connector listener is off until it has
an address and a certificate:

| Setting | Meaning |
|---|---|
| `BASTION_SSH_CONNECTOR_ADDR` | Listening address, for example `:8022`. Empty: no connectors |
| `BASTION_SSH_CONNECTOR_PROXIED_ADDR` | Listener behind the console's HTTPS front, for example `:8024`: each connection starts with a PROXY header (v1 or v2). Never publish it |
| `BASTION_SSH_CONNECTOR_TLS_CERT_FILE`, `BASTION_SSH_CONNECTOR_TLS_KEY_FILE` | The certificate the sites check, for the name they dial. Read again when the files change |

**On port 443** ([ADR-0134](../adr/0134-site-connectors-on-443.md)). With
the Traefik front of `compose.tls.yaml`, sites dial the console's name on
443: Traefik sends the connections that ask for the protocol
`bastionos-connector/1` to `BASTION_TLS_CONNECTORS` (`ssh-gateway:8024`,
several separated by commas, empty for none), with the console's
certificate on the site's side and the internal authority on the
gateway's. Nothing to open besides 443, no certificate of its own for the
gateway. Behind another front, do the same: choose by ALPN, end TLS with
the console's certificate, open TLS to port 8024 (internal authority, name
`ssh-gateway`) with `send-proxy-v2` (HAProxy) or `proxy_protocol on`
(nginx). For example with HAProxy:

```haproxy
frontend https
  mode tcp
  bind :443 ssl crt /etc/haproxy/console.pem alpn h2,http/1.1,bastionos-connector/1
  use_backend connectors if { ssl_fc_alpn -i bastionos-connector/1 }
  default_backend console_http   # your console backend, reached as today
backend connectors
  mode tcp
  server gw ssh-gateway:8024 ssl ca-file /etc/haproxy/internal-ca.pem verifyhost ssh-gateway send-proxy-v2
```

- The sites must reach this port, and only this one. Publish it through a
  TCP load balancer (no TLS termination: the connector checks the
  gateway's certificate itself).
- Compose publishes it on `BASTION_CONNECTOR_PORT` (8022), with the
  development certificate: give the gateway a certificate of your own
  before a real site connects.
- Helm: name a `kubernetes.io/tls` Secret in
  `sshGateway.connectorTLSSecret`; the listener is then the port
  `sshGateway.service.connectorPort` (8022) of the SSH gateway's service.
- Then create the connector in the console (**Site connectors**), copy
  its token, and put a zone behind it.

**At the site.** [`deploy/connector/compose.yaml`](../../deploy/connector/compose.yaml)
runs the `site-connector` image:

| Setting | Meaning |
|---|---|
| `BASTION_CONNECTOR_GATEWAY` | `host:port` of the central BastionOS, by the name of its certificate: the console's name and `443`, the direct listener (`8022`), or an external access portal's public name and `443` ([ADR-0142](../adr/0142-site-gateways-through-external-access-portals.md)). Several, comma-separated: each link goes to one and moves to the next when it cannot link |
| `BASTION_CONNECTOR_TOKEN_FILE` | File that holds the token |
| `BASTION_CONNECTOR_ALLOW` | Required. What the central BastionOS may reach: `10.20.0.0/16:22,10.20.5.4:2222-2230` |
| `BASTION_CONNECTOR_CA_FILE` | Certificate authority of the gateway's certificate, when it is not a public one |
| `BASTION_CONNECTOR_HOST_KEY_FILE` | The connector's own key, made at its first start (`/var/lib/bastionos/connector_host_key`). Keep it across restarts |
| `BASTION_CONNECTOR_LINKS` | Links kept open, 2 by default, 8 at most, and at least one per address of `BASTION_CONNECTOR_GATEWAY` |
| `BASTION_CONNECTOR_PROXY` | HTTP proxy of the site, `http://proxy:3128` (or `https://`), used with `CONNECT`. Unset: `HTTPS_PROXY` and `NO_PROXY`; `direct`: none |
| `BASTION_CONNECTOR_PROXY_USER`, `BASTION_CONNECTOR_PROXY_PASSWORD_FILE` | Basic authentication at the proxy (never in the URL) |
| `BASTION_CONNECTOR_PROXY_CA_FILE` | Authority of an `https://` proxy's certificate |

- Outbound only: one TLS 1.3 connection per link to the central
  BastionOS, directly or through the site's proxy. No inbound port, no
  VPN, no database. Only the link uses the proxy, never the assets. A
  proxy that inspects TLS must leave the console's name alone.
- The connector resolves the names of the assets itself: an asset of the
  zone can be given by a name only the site knows.
- A reinstalled connector has a new key and is refused until an
  administrator clears the trusted key in the console (**Forget the
  key**). A lost machine: ask for a new token, which drops its links.
- With several gateway replicas, a link ends on one of them. Until the
  relay between replicas exists, a connection that reaches a replica
  without a link fails with a message that says so: open at least as
  many links as there are replicas, and expect a share of failures when
  the balancer puts two links on one replica.

## Access relays

An access relay ([ADR-0043](../adr/0043-access-relay.md)) is the only part
of BastionOS that the Internet reaches. It carries users' HTTPS and SSH
connections to the central BastionOS without reading them. It holds no
account, no right and no secret of BastionOS. The central BastionOS opens
no port: its **relay entry** dials out to each relay.

Only external members of the relay's organization come in through it, with
a second factor; through it the console answers only what they need, and
single sign-on only for the providers the organization opened to its relays.
To try a relay on one computer, next to a development stack:
[`scripts/relay-local.sh`](../../scripts/relay-local.sh) starts the entry and
a relay ([`compose.relay-local.yaml`](../../deploy/compose/compose.relay-local.yaml),
HTTPS on `localhost:8445`, SSH on `127.0.0.1:2224`) and prints what to
declare in the console.

**At the central BastionOS.** The relay entry needs:

| Setting | Meaning |
|---|---|
| `BASTION_INTERNAL_TLS_*`, `BASTION_CONTROLPLANE_INTERNAL_URL` | Internal mTLS, with the identity `entry` |
| `BASTION_ENTRY_SSH_GATEWAY` | `host:port` of the SSH gateway's entry listener (`BASTION_SSH_ENTRY_ADDR` on the gateway, for example `:8023`) |
| `BASTION_ENTRY_KEY_FILE` | The entry's own key. Made at the first start when the file does not exist; its public half is in the entry's log (`key`) |
| `BASTION_ENTRY_WEB_BACKEND`, `BASTION_ENTRY_WEB_CERT_FILE`, `BASTION_ENTRY_WEB_KEY_FILE` | The console's web server, and the certificate of the public name users type. All three or none: without them, only SSH is carried |
| `BASTION_ENTRY_CONNECTOR_GATEWAY` | `host:port` of the SSH gateway's listener behind the HTTPS front (`ssh-gateway:8024`): site gateways may then link through the portals. Needs the web certificate. Empty by default: their links are refused |
| `BASTION_ENTRY_INSTANCE` | This replica, as the console shows it (the host name by default) |

- Compose: [`compose.relay.yaml`](../../deploy/compose/compose.relay.yaml)
  adds the entry beside the stack, with its key in a volume and a
  development certificate of the public name.
- Helm: set `relayEntry.enabled`, with:
  - `relayEntry.keySecret`: a Secret holding the entry's private key, the
    same for every replica, for example
    `ssh-keygen -t ed25519 -N '' -C bastionos-entry -f entry_key`, then
    `kubectl create secret generic bastionos-relay-entry-key --from-file=entry_key`.
    Its public half (`ssh-keygen -y -f entry_key`) is what every relay is
    started with.
  - `internalTLS.secrets.relayEntry`: the entry's internal certificate,
    for `spiffe://<trustDomain>/entry`.
  - `relayEntry.webTLSSecret`: a `kubernetes.io/tls` Secret with the
    certificate of the public name. Empty: web connections are refused.
  - `sshGateway.hostKeySecret`: the gateway's entry listener runs with
    its SSH listener, behind a ClusterIP service that only the entry may
    reach (NetworkPolicy).
- The entry needs outbound access to the link port of each relay, and
  nothing inbound.

**On the relay host.** [`deploy/relay/compose.yaml`](../../deploy/relay/compose.yaml)
runs the `access-relay` image:

| Setting | Meaning |
|---|---|
| `BASTION_RELAY_CENTRAL_KEYS` | The entry's public key (`authorized_keys` format). Several, comma-separated, for a rotation or several installations |
| `BASTION_RELAY_LINK_ADDR` | The link port the entry dials (`:7443`) |
| `BASTION_RELAY_WEB_ADDR`, `BASTION_RELAY_SSH_ADDR` | The ports users reach (HTTPS and SSH) |
| `BASTION_RELAY_MAX_CONNECTIONS`, `BASTION_RELAY_MAX_PER_ADDRESS`, `BASTION_RELAY_RATE_PER_ADDRESS` | Limits applied before anything reaches the central BastionOS. An address is an IPv4 address or an IPv6 /64 |
| `BASTION_RELAY_IDLE_TIMEOUT` | A user's connection that carries nothing for that long is closed (`15m`; `0`: never). SSH clients that stay silent longer need a keepalive (`ServerAliveInterval`) |
| `BASTION_RELAY_LINK_BIND` | In `deploy/relay/compose.yaml`: the host address the link port is published on (every interface by default). Whatever it is, let only the entry's address reach the port; a port Docker publishes bypasses ufw and firewalld, so filter in the `DOCKER-USER` chain or upstream |

1. Start the relay. It prints the fingerprint of its own key (`host_key`
   in its log). Keep its volume: a reinstall without it makes a new key,
   which the entry refuses until it is declared.
2. In the console, **Relays**, declare it: the address the entry dials
   and that fingerprint. The entry dials it within 30 s; the relay's
   panel shows the link of each entry replica.
3. Point the public name at the relay host.

**Firewall and DNS.**

- Open the HTTPS and SSH ports to users. Open the link port to the
  central BastionOS's outbound addresses only.
- The certificate of the public name is held at the central BastionOS,
  not on the relay. Restrict who may issue it with a DNS CAA record (and
  `accounturi` for ACME) so that the relay's host provider cannot obtain
  one.
- A relay whose key changes is refused, the console shows the mismatch,
  and the attempt is audited. Declare the new fingerprint only after
  checking the reinstall.

**Site gateways through the portals** ([ADR-0142](../adr/0142-site-gateways-through-external-access-portals.md),
Enterprise Basic). A site gateway can dial an external access portal
instead of the central BastionOS, so that the central BastionOS opens no
inbound port at all:

1. On the central BastionOS, set `BASTION_ENTRY_CONNECTOR_GATEWAY=ssh-gateway:8024`
   (compose with `compose.enterprise.yaml`, whose gateway listens on
   `:8024`) and restart the entry.
2. At the site, set `BASTION_CONNECTOR_GATEWAY` to the portal's public
   name on 443, or to two portals (`portal-a.example.com:443,portal-b.example.com:443`).
   The site gateway checks the portal's public certificate, as a browser
   does: no CA file is needed with a public authority.
3. Once every site gateway goes through a portal, the console's 443 may
   stop taking them (`BASTION_TLS_CONNECTORS=`) and 8022 need not be
   published.

The portal reads only the ClientHello to tell a site gateway from a
browser; TLS ends at the entry, the token and the host key are checked by
the central gateway as for a direct link. Disabling a portal, or the
targeted freeze of panic mode, cuts the site gateways that link through it
alone. Helm: not exposed yet.

## Second-factor seed key

TOTP seeds are encrypted with a 256-bit key that never enters the database
([MFA](../features/MFA.md)). While users or administrators must enrol
(`BASTION_MFA_REQUIRE_USERS`, `BASTION_MFA_REQUIRE_ADMINS`), the control
plane does not start without it.

- Compose: `scripts/dev-secrets.sh` generates it (`mfa_seed_key`, git-ignored).
- Helm: create a Secret and name it in `controlplane.mfa.seedKeySecret`; the
  chart refuses to render without it, unless `controlplane.mfa.seal` is
  `openbao`.

  ```sh
  openssl rand -hex 32 > seed-key
  kubectl create secret generic bastionos-mfa-seed-key --from-file=seed-key
  ```

Back the key up apart from the database: losing it means resetting every
second factor (`controlplane admin reset-mfa`) and enrolling again.

## Demonstration directory (development only)

To try the LDAP synchronization and the login of directory users
([ADR-0029](../adr/0029-directory-sync.md), [ADR-0030](../adr/0030-directory-login.md))
without a real directory, `scripts/demo-ldap.sh` starts `demo-ldap`
(`deploy/compose/compose.demo-ldap.yaml`): an OpenLDAP server over LDAPS with
its own CA, six people, four groups and a read-only bind account. It creates
the CA, the certificate, random passwords and the entries once, in
`deploy/compose/.secrets/demo-ldap/` (git-ignored), starts the container in
the same Compose project as the control plane, and prints the values to enter.
`scripts/demo-ldap.sh --print` prints them again. Never deploy it.

In Administration > Directories > New directory:

| Field | Value |
| --- | --- |
| Flavor | OpenLDAP |
| URL | `ldaps://demo-ldap:636` |
| CA certificate | contents of `deploy/compose/.secrets/demo-ldap/certs/ca.crt` |
| Bind DN | `cn=bastionos,ou=services,dc=demo,dc=bastionos,dc=local` |
| Bind password | contents of `deploy/compose/.secrets/demo-ldap/bind_password` |
| User base DN | `ou=people,dc=demo,dc=bastionos,dc=local` |
| Group base DN | `ou=groups,dc=demo,dc=bastionos,dc=local` |
| Filters and attributes | empty: the OpenLDAP defaults apply |

People: `alice.martin`, `bruno.leroy`, `chloe.dubois`, `david.moreau`,
`emma.petit`, `felix.garnier`, all with the password in `users_password`.
Groups (`groupOfNames`): `bastion-admins` (alice.martin), `ops-linux`
(alice.martin, bruno.leroy, chloe.dubois), `dba` (bruno.leroy, david.moreau),
`support` (emma.petit, felix.garnier, chloe.dubois). The bind account reads
the tree but not the passwords; anonymous users read nothing. From the host,
the server answers on `ldaps://localhost:16636` (`BASTION_DEMO_LDAP_PORT`).
To start over: `docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.demo-ldap.yaml rm -sfv demo-ldap`,
then delete `deploy/compose/.secrets/demo-ldap/`.

## Demonstration identity provider (development only)

To try OpenID Connect single sign-on ([ADR-0031](../adr/0031-oidc-single-sign-on.md))
without a real provider, `scripts/demo-sso.sh` starts `demo-sso`
(`deploy/compose/compose.demo-sso.yaml`): [Dex](https://dexidp.io) in front
of the demonstration directory above, which it starts first if needed. Its
people sign in with their directory password, and Dex sends their groups.
The script writes Dex's configuration and a random client secret once, in
`deploy/compose/.secrets/demo-sso/` (git-ignored). It restarts the control
plane with `BASTION_PUBLIC_URL` (default `http://127.0.0.1:${BASTION_WEB_PORT}`)
and `BASTION_SSO_ALLOW_HTTP_ISSUERS=true`, with the Compose files the
running stack was started with (`compose.enterprise.yaml` and the others:
single sign-on is an Enterprise feature), then restarts the console's proxy,
which looks up the control plane only once, when it starts. Last, it prints the values, naming the files that hold the secrets
rather than printing them. `scripts/demo-sso.sh --print` prints them again. Never deploy it.

The issuer is `http://dex.localhost:15556/dex` (`BASTION_DEMO_SSO_PORT`).
The browser and the control plane must reach the same address. Chrome,
Edge and Firefox resolve `*.localhost` to the loopback address, where the
port is published. On the Compose network, `dex.localhost` is an alias of
the container.

In Administration > Identity providers > New provider:

| Field | Value |
| --- | --- |
| Name | anything, e.g. `Démo SSO` |
| Issuer | `http://dex.localhost:15556/dex` |
| Client ID | `bastionos` |
| Client secret | contents of `deploy/compose/.secrets/demo-sso/client_secret` |
| Groups claim | `groups` |
| Scopes | `openid profile email groups` |
| Username claim | `email` |

The username claim `email` keeps these accounts apart from the same people
synchronized from the directory, whose usernames are their `uid`. Then sign
out: the login page offers the provider. To start over: `docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.demo-ldap.yaml -f deploy/compose/compose.demo-sso.yaml rm -sf demo-sso`,
then delete `deploy/compose/.secrets/demo-sso/`.

## Premium modules in the local stack (development only)

`deploy/compose/compose.premium.yaml` adds the five premium modules to the
stack ([ADR-0075](../adr/0075-premium-modules-and-module-grants.md)):
Access Workflow, Secrets Autopilot, Infrastructure Discovery, Compliance
Center and Operations & HA. It builds their images from a checkout of
`bastionos-premium` next to this repository (`BASTION_PREMIUM_DIR` names
another place), creates one database per module on the stack's PostgreSQL
(each module migrates its own), gives each module the certificate
`scripts/dev-secrets.sh` makes for `spiffe://bastionos/module/<id>`, gives
Infrastructure Discovery its sealing key (`.secrets/discovery_seal_key`,
to back up with its database), and sets the control plane's
`BASTION_MODULE_URLS`:

```sh
./scripts/dev-secrets.sh
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.premium.yaml up -d --build
```

The console then shows each module's pages: Access requests and Approval
workflows, Scheduled rotations, Discovery, Compliance and Access reviews,
Operations. Changes need a license that entitles the module; without one,
its pages stay read-only. To leave a module out, stop its service: its
pages disappear and the others are unaffected. A production deployment
gives each module its own database login over verified TLS
(`sslmode=verify-full`) and a certificate of the installation's internal CA.

## Premium modules with Helm

The chart runs each module as a Deployment of two replicas (their
background work is claimed under database locks, so replicas do not repeat
it), with a Service on its mTLS API (8443) and a NetworkPolicy that lets
only the control plane reach it. Each is off by default
(`premiumModules.<module>.enabled`); the control plane's
`BASTION_MODULE_URLS` lists the enabled ones. A module needs:

- `internalTLS.enabled`, and a `kubernetes.io/tls` Secret in
  `premiumModules.<module>.tlsSecret` whose certificate, from the
  installation's internal CA, names `spiffe://<trustDomain>/module/<id>`
  ([INTERNAL-MTLS](../architecture/INTERNAL-MTLS.md));
- its own database on `externalServices.postgres`'s server, reached with
  the same `sslMode` and CA: create the database and a login that owns it
  (`premiumModules.<module>.database.name` and `.user`, password in
  `.passwordSecret`); the module applies its own migrations at start;
- for Infrastructure Discovery, `premiumModules.infrastructureDiscovery.sealKeySecret`:
  32 random bytes, base64 or hex, that seal the sources' credentials. Back
  it up with that database, which is useless without it.

`premiumModules.imageRegistry` names the registry of the premium images
when it is not `global.imageRegistry`. The chart refuses a module without
internal mTLS, its certificate Secret, a PostgreSQL host or, for
Infrastructure Discovery, its sealing key. Back up each module's database
like the core's ([BACKUP-RESTORE](BACKUP-RESTORE.md)).

```yaml
premiumModules:
  accessWorkflow:
    enabled: true
    database: {name: access_workflow, user: access_workflow,
               passwordSecret: {name: bastionos-db-access-workflow, key: password}}
    tlsSecret: bastionos-access-workflow-tls
```

## Upgrades

Migrations run first (Compose service `migrate`, Helm `pre-upgrade` hook)
and are expand-only, so replicas of the previous version keep serving
while the new ones start ([DATABASE-SCHEMA](../features/DATABASE-SCHEMA.md) §2).
Upgrade the **control plane before the gateways**: a gateway may rely on
control-plane fields that a previous control plane does not know. For
example, a gateway that records commands (ADR-0025) refuses commands and
ends a shell at its first command line while its control plane does not
accept their reports.

### Policy actions (ADR-0024)

The first version with policy actions (`connect`, `download`, `upload`)
changes what a policy means, so the two versions must not decide side by
side for policies that use them:

1. Upgrade the control plane, and wait until no replica of the previous
   version serves (`kubectl rollout status deployment/<fullname>-controlplane`, where `<fullname>` is the chart's full name, usually `<release>-bastionos`).
   Policies keep their meaning during the rollout: allows grant `connect`,
   denies take every action.
2. Upgrade the gateways. A previous gateway still serving gets only grants
   with `connect`; a grant without it is refused (`GATEWAY_OUTDATED`).
3. Only then create allows without `connect` (file transfers only) or
   denies that take some actions away. A previous control plane ignores
   actions: it would read a transfers-only allow as a full allow.
