# Two hosts behind a virtual IP (Compose)

BastionOS on two Linux hosts with Docker Compose, behind one virtual IP
(VIP) that keepalived moves to the host that serves
([ADR-0143](../adr/0143-active-passive-and-active-active.md)). Enterprise
only. For Kubernetes, use the Helm chart with `replicas` above 1 instead:
the Services route to the ready pods and no VIP is needed.

Two ways: **everything included** (below, recommended: two full hosts and
a witness, PostgreSQL, OpenBao and storage replicated by BastionOS,
[ADR-0146](../adr/0146-everything-included.md)), or **your own services**
(sections 1 to 4: both hosts use a PostgreSQL, an OpenBao and an object
storage you run elsewhere).

## Everything included (three machines)

Machines: A and B run BastionOS, W (the witness) only keeps the quorum
(etcd and OpenBao, small VM). All three on one network, reaching each
other on 2379, 2380, 8200 and 8201; A and B also on 5432, 8008, 8888 and
18888. Same Docker and Compose as a normal installation. Each
`bastionos apply` of the three machines, the witness's included, closes
these ports to the rest of the network with nftables (table
`inet bastionos_ha`, kept at boot); `sudo bastionos ha firewall off`
removes it on a machine and keeps it off.

1. On A, an Enterprise installation (license imported, edition
   Enterprise), with the bundled OpenBao or with your own (see below):

       sudo bastionos ha init a=10.0.0.11 b=10.0.0.12 w=10.0.0.13

   The first name is this host. Data and license are kept; PostgreSQL,
   OpenBao and the storage restart in their replicated form, alone for
   now. Run it again with the same arguments if it stopped halfway.
2. In the console, Administration > High availability > Add a host: B as
   a full host, then W as the witness. Paste each command on its machine
   (`install.sh join URL`, which asks for the token), compare the six-digit code, accept, then
   `sudo bastionos join-finish` there. B starts on standby, its PostgreSQL
   as a synchronous replica.
3. Set the virtual IP on the page (section 3 below), listing A and B.
4. The page shows six checks; all must be green, "witness" included.

What happens when a machine is lost:

| Lost | Effect |
|---|---|
| Active host, clean stop | the other takes over in about 10 s |
| Active host, power cut | about a minute (PostgreSQL leader TTL, then the lease) |
| PostgreSQL leader | the replica is promoted, no committed write lost (synchronous) |
| Witness | nothing stops; the page flags the witness |
| A host comes back | it rejoins on standby, its database rewound and streaming |

The virtual IP carries a load balancer (HAProxy, [ADR-0147](../adr/0147-load-balancer-on-the-virtual-ip.md)):
on the host that holds it, HAProxy passes each connection to a host that
serves, with the client's address (PROXY protocol). With Standard that is
the active host; with Ultimate both hosts serve, each client staying on
one. The services listen on each host's own address, which still reaches
that host alone.
It balances the SSH, RDP, database and site gateway ports, and the
console's 443 and 80 when BastionOS serves HTTPS itself. With an existing
reverse proxy (`BASTION_TLS_MODE=proxy`), it balances the console's plain
port (`BASTION_WEB_PORT`) instead: point that proxy at the virtual IP. Each
request goes to a host whose control plane is ready.

Rehearse with `docker stop`, then a hard power-off, of the active host,
and check that a session opens through the VIP and that the data written
just before is there. `scripts/ha-bundled-drill.sh` repeats the database,
OpenBao and storage failovers on one machine.

### With your own OpenBao

`bastionos ha init` also works on an installation that uses your OpenBao
([Using an existing OpenBao](DEPLOYMENT-AND-HA.md#using-an-existing-openbao)).
BastionOS then replicates PostgreSQL and the storage on the three
machines, and OpenBao stays yours:

- BastionOS runs no OpenBao on its hosts and adds no node to yours. The
  witness runs etcd and a small health service in its place; ports 8200
  and 8201 need not be open between the two full hosts.
- BastionOS knows one address (`BASTION_OPENBAO_ADDR`). If your OpenBao is
  a cluster, put it behind one address that follows its active node (load
  balancer or virtual IP), with a certificate valid for that address.
- A single OpenBao server is a single point of failure for new sessions:
  while it is out of reach the open sessions go on, new ones that need a
  secret are refused, and everything resumes by itself when it answers
  again. A failover between A and B still works meanwhile.
- All three machines, the witness included, must reach it. Unsealing it
  after a restart is yours to do.

## Your own services

## What you get

| License | Host A (VIP) | Host B |
|---|---|---|
| Ultimate (active/active) | serves | serves too, hot: takes the VIP at once when A fails |
| Standard (active/passive) | active | on standby: alive, not ready, SSH and database ports closed; becomes active when A's control plane stops (at once) or dies (within 60 s) |
| Basic, or a lapsed license | serves | its services fail after two minutes and are restarted, as a second instance in Community |

BastionOS does not move the VIP itself: keepalived does, following
`service healthcheck --ready` of the local control plane. `BASTION_NODE`
makes each host active or on standby as a whole: a gateway serves only on
the host whose control plane is active.

Sessions open on a host that fails are lost; users reconnect through the
VIP. A host that stops cleanly (upgrade, `docker compose stop`) lets its
sessions drain first (ADR-0059).

## What both hosts share

The hosts do not replicate anything themselves. They need, outside them:

- **PostgreSQL**: one cluster of yours (Patroni, a cloud service...) that
  both reach at one address, with TLS (`sslmode=verify-full`).
- **S3**: one bucket for the session recordings.
- **OpenBao**: one cluster of yours
  ([Using an existing OpenBao](DEPLOYMENT-AND-HA.md#using-an-existing-openbao)).
  The bundled OpenBao cannot be shared.
- **The same `deploy/compose/.secrets`**: SSH host key (clients see one key
  behind the VIP), the database listener's certificate, the internal CA and
  certificates, the MFA seed key, the PostgreSQL and S3 credentials.

The premium modules are not covered by `compose.ha-hosts.yaml` yet (their
database is the bundled PostgreSQL).

## 1. First host (A)

1. Install BastionOS Enterprise as usual, with the existing OpenBao
   (`bastionos install`, then `bastionos upgrade --edition enterprise`).
   - The console's address is the VIP's DNS name, for example
     `bastion.example.com`. Choose a certificate that does not depend on
     which host answers: `letsencrypt-dns`, `files` or `proxy`. HTTP-01
     (`letsencrypt`) works only on the host that holds the VIP.
   - Listen on every interface (`BASTION_BIND_ADDR=0.0.0.0`), so that the
     ports answer on the VIP when it arrives.
2. Put in `/var/dck/bastionos/deploy/compose/.secrets/`:
   `postgres_password` (the runtime role of the shared PostgreSQL),
   `postgres_ca.pem` (the CA of its certificate), `s3_access_key`,
   `s3_secret_key`.
3. Add to `/var/dck/bastionos/deploy/compose/.env`:

   ```sh
   BASTION_HA_HOSTS=yes
   BASTION_NODE=a
   BASTION_HA_DATABASE_URL=postgres://bastionos@db.example.com:5432/bastionos?sslmode=verify-full&sslrootcert=/run/secrets/postgres_ca
   BASTION_HA_S3_ENDPOINT=https://s3.example.com
   BASTION_HA_S3_BUCKET=bastionos-recordings
   ```

4. `sudo bastionos apply`: `BASTION_HA_HOSTS=yes` adds
   `compose.ha-hosts.yaml`, which points the stack at the shared services
   and does not start the bundled PostgreSQL and SeaweedFS. The schema is
   migrated on the shared PostgreSQL (once: both hosts take a lock).
5. Import the license (Settings > License).

## 2. Second host (B)

From the console (ADR-0144): Installation > High availability > Add a
host, then paste the command it shows on B (`install.sh join`) and the
token when it asks for it, compare
the six-digit code on both sides and Accept. B installs the same version,
receives A's `.env` and `.secrets/` (stored in OpenBao by each
`bastionos apply` on A) and starts on standby. Or by hand:

1. Install the same version, Enterprise, with the same answers.
2. Copy A's `/var/dck/bastionos/deploy/compose/.secrets/` and `.env` to
   B, then set `BASTION_NODE=b` in B's `.env`.
3. `sudo bastionos apply`. With Standard, `bastionos` reports "This host is
   on standby: another one is active."

Check on each host:

```sh
docker exec bastionos-controlplane-1 /usr/local/bin/service healthcheck --ready && echo active || echo standby
```

## 3. The virtual IP

From the console (ADR-0145): Installation > High availability > Virtual
IP. Give the address with its prefix (`192.0.2.10/24`), a VRRP router ID
free on the segment (51 by default) and, for each host, the interface and
the host's own address on it. Each control plane writes its machine's
`keepalived.conf` into the `ha-vip` volume within 5 seconds, and the
`keepalived` container of `compose.ha-hosts.yaml` (host network, root
with the network capabilities only) applies it. The address goes to the
host whose control plane answers `/readyz` (`BASTION_HA_CHECK_URL`,
default `http://127.0.0.1:${BASTION_API_PORT}/readyz`). "Stop managing"
lets it go.

The page's checks tell whether the installation can fail over: two full
hosts heard, one version, one active host, the shared files published, the
virtual IP on every full host.

With a keepalived of your own instead, leave the virtual IP unset (the
container then holds nothing) and use, on both hosts, with the VIP
`192.0.2.10/24` on `eth0`; on B, `state BACKUP` and `priority 100`:

```conf
global_defs {
  enable_script_security
  script_user root
}

vrrp_script bastionos_active {
  script "/usr/bin/docker exec bastionos-controlplane-1 /usr/local/bin/service healthcheck --ready"
  interval 3
  timeout 5
  fall 2
  rise 2
}

vrrp_instance BASTIONOS {
  state MASTER
  interface eth0
  virtual_router_id 51
  priority 150
  advert_int 1
  authentication {
    auth_type PASS
    auth_pass change-me
  }
  virtual_ipaddress {
    192.0.2.10/24
  }
  track_script {
    bastionos_active
  }
}
```

- The check fails on a standby, a stopped control plane and a host whose
  PostgreSQL is out of reach; the VIP then goes to the other host. With
  Ultimate both pass, and the priorities keep the VIP on A.
- Both hosts must be on one network segment (VRRP). In a cloud that
  forbids it, use the provider's load balancer with a health check on the
  same command's result, or Kubernetes.
- Point the DNS name of the console, `BASTION_SSH_PUBLIC_HOST` and
  `BASTION_DB_PUBLIC_HOST` at the VIP.
- Site gateways dial the VIP's name: list it in
  `BASTION_CONNECTOR_GATEWAY` (ADR-0142).

## 4. Rehearse

1. Open an SSH session through the VIP, note who holds the VIP
   (`ip addr show eth0` on each host).
2. On the page, "Test the failover" (with Standard): A's control plane
   gives its lease up and steps down, its open sessions going on until
   they end; B takes over within seconds and the VIP follows. Or, on A:
   `docker stop bastionos-controlplane-1`. With Standard, B's control
   plane takes over at once, B's gateways within a few seconds, and the VIP
   moves within about 6 s (2 failed checks). The session on A goes on until
   A's gateways lose their control plane (`BASTION_SSH_CONTROLPLANE_LOSS_LIMIT`).
3. Open a new session through the VIP: it lands on B.
4. `docker start bastionos-controlplane-1` on A: A is now the standby.
5. Power A off instead: B takes over within about 60 s (the lease's TTL).

## Upgrades

Upgrade the standby host first, then the active one (`sudo bastionos
upgrade X.Y.Z`): its clean stop hands the lease over at once, and its
open sessions drain before it stops. Both hosts must run the same version
afterwards: the schema is shared.

The witness takes each version too, first: `sudo bastionos upgrade X.Y.Z`
there fetches the deployment files and its images only.

### A witness that joined before 1.6.6

Until 1.6.5 a witness received all the shared secrets of the cluster
(database and storage passwords, keys of the other machines) and uses almost
none. Once it runs 1.6.6, list on the witness what it does not need, with
its own name in place of `W`:

```sh
cd /var/dck/bastionos/deploy/compose/.secrets
sudo find . -type f ! -path ./internal-tls/ca.pem ! -path ./openbao_unseal_key \
  ! -path './ha-node.*' ! -path './ha-nodes/W.*' ! -path ./postgres_ca.pem
```

Check the list, then run the same command with `-delete` at its end. Never
run it on a full host, nor on a witness that still runs 1.6.5: its upgrade
needs these files. Deleting them does not undo what was read before: renew
the secrets that someone else may have read on this machine.

### From 1.6.0 to 1.6.3, with everything included

In these versions a machine that joined leaves the OpenBao cluster at the
next restart of its OpenBao. Upgrade the three machines to 1.6.4 before
restarting any of them: each upgrade puts the corrected file in place
before it starts anything. The
witness's 1.6.3 command cannot upgrade it: there, once,

    sudo sed -i 's/^BASTION_EDITION=.*/BASTION_EDITION=community/' /var/dck/bastionos/deploy/compose/.env
    sudo bastionos upgrade 1.6.4 --no-backup

(the witness runs no edition: only this check reads the line).

If a machine was restarted before, `bao operator raft list-peers` lists
fewer than three members. After the upgrade, choose the machine whose
OpenBao serves the current data (the active host's control plane reads its
secrets) and take a backup there (`sudo bastionos backup`). Then, on the
two other machines, stop OpenBao, empty its `openbao-data` volume and start
it again: each joins as a new member and copies the data. Never empty the
three.

## Certificates

With everything included, the first host holds the key of the internal
authority and makes the certificates of the three machines, for ten years.
Those made by 1.6.4 or earlier last one year: the upgrade of the first host
renews them all, and both generations work together meanwhile. The other
machines cannot sign theirs (ADR-0150); copy them once from the first host,
at any time before the first year ends, then apply:

```sh
sudo tar -C /var/dck/bastionos/deploy/compose/.secrets -cf - \
  --exclude=ca.key --exclude=ca.srl internal-tls ha-nodes |
  ssh root@OTHER-HOST 'tar --overwrite -C /var/dck/bastionos/deploy/compose/.secrets -xf - && bastionos apply &&
    cd /var/dck/bastionos/deploy/compose && docker compose restart'
```

Run it once per other machine. `/var/dck/bastionos` is the default
installation directory: put yours if it differs, on either side. The command
needs SSH access as root to the other machine; without it, write the archive
to a file (`-cf certificates.tar`, readable by root only, as it holds private
keys), carry it over by any safe means, run the commands between quotes there
as root with `-xf certificates.tar`, and delete the file on both machines.

`bastionos status` names the certificates with less than a month left, and
`bastionos apply` on such a machine warns six months ahead.

## Spreading the load (Ultimate)

Everything included does it (above). With services of your own, put a
load balancer of your own on the VIP in TCP mode, sending a PROXY header
(version 2) to each host's own address, and give each host:

- `BASTION_PROXY_PROTOCOL_FROM`: the load balancers' addresses, the only
  ones whose header is read (SSH, RDP and database gateways, Traefik);
- on the SSH gateway, `BASTION_GATEWAY_INSTANCE` (different on each
  host), `BASTION_GATEWAY_PEER_ADDR=:8444` and
  `BASTION_GATEWAY_PEER_URL=https://<this host's address>:8444`, port
  8444 published on that address and open between the hosts: live views
  then reach a session held by the other host (ADR-0038).
