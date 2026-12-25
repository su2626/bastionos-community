# ADR-0146: "Everything included": replicated PostgreSQL, OpenBao and storage, and a witness

- Status: Accepted (design approved by the product owner, 2026-12-18)
- Date: 2026-12-18
- Builds on: [ADR-0143](0143-active-passive-and-active-active.md),
  [ADR-0144](0144-joining-a-host.md),
  [ADR-0145](0145-virtual-ip-from-the-console.md)

## Context

Steps 1 and 2 of high availability "in one click" (ADR-0144, ADR-0145)
join a second host and move a virtual IP, but both hosts still use the
first host's PostgreSQL, OpenBao and object storage, or services the
operator runs. Losing that machine loses the installation. The third step
replicates them, without the operator setting up a database cluster.

Three machines: two full hosts and a witness, so that a quorum survives the
loss of any one of them.

## Decision

1. **One command on the first host.** `bastionos ha init THIS=ADDRESS
   OTHER=ADDRESS WITNESS=ADDRESS` (Enterprise, bundled OpenBao only) mints
   a certificate per host from the internal CA (`.secrets/ha-nodes/`),
   writes the `BASTION_HA_*` variables, adds `compose.ha-bundled.yaml`,
   publishes the shared files (the certificates travel in them) and
   restarts. Data and license are kept. It can be run again with the same
   hosts. The other hosts then join from the console as in ADR-0144; a
   witness can be chosen only when the installation is bundled.
2. **A new image, `bastionos/ha-node`.** `postgres:17-alpine` with Patroni
   5.0.0 (in a virtual environment) and etcd 3.6.18. Services run with
   `network_mode: host`, bound to `BASTION_HA_ADDRESS`, TLS everywhere with
   the per-host certificates.
3. **etcd** (2379, 2380) on the three machines: the first host starts
   alone, each joining host adds itself (`member add`).
4. **PostgreSQL under Patroni** (5432, 8008) on the full hosts. Patroni
   takes over the existing data directory, synchronous replication,
   `pg_rewind` so that a former leader comes back as a replica. The
   services reach it by a multi-host URL with
   `target_session_attrs=read-write`, so they follow the leader by
   themselves.
5. **OpenBao** (8200, 8201) with Raft storage on the three machines,
   `retry_join`, the same static seal key. The first host keeps its node
   ID; its address is rewritten once with `peers.json`. The members that
   join never get that file: it replaces the whole membership, and a
   member that read it at its next start left the cluster (fixed in 1.6.4,
   `scripts/ha-openbao-restart-test.sh`).
6. **Object storage.** Each full host keeps its own SeaweedFS server, and
   `filer.sync -isActivePassive` copies each way. Only the filer ports
   (8888, 18888) are published, on `BASTION_HA_ADDRESS`: gRPC with mutual
   TLS, HTTP signed with keys derived from `.secrets/ha_seaweed_jwt_key`.
7. **The witness** runs etcd and OpenBao only
   (`compose.ha-witness.yaml`), never a load balancer or a console. The
   control planes probe its OpenBao health over TLS and record it; the
   page's sixth check says whether it is heard. Its version of
   BastionOS comes with that answer (response header
   `X-BastionOS-Version`, set by `openbao/ha.sh` on the witness).
8. **Defects of steps 1 and 2 found by the rehearsal, fixed here.** A
   standby host's gateways now see that their control plane is on standby
   (`lease.StandbyAt` on its `/readyz`) and wait instead of failing; a
   standby host is recorded on the page (`ext.OnStandby`); the installer
   bundle carries `compose.ha-hosts.yaml`; the Enterprise image creates its
   `state/ha` directory; a virtual IP may list a single host (premium
   migration 0006; keepalived refuses unicast without a peer, so the block
   is left out).

Rehearsed on three machines (Docker-in-Docker hosts on one network, the
release images, the real installer): Community install, Enterprise
license, `ha init`, second host and witness joined from the console, six
checks out of six. Stopping the active host: console and writes back on
the other within about 10 s. Stopping the PostgreSQL leader: the replica
promoted, no row lost. Killing the active host and leader at once: console
and writes back in 52 s; the killed host came back as a synchronous
replica (rewound) and on standby. Without the witness the installation
keeps serving and the page flags it. `scripts/ha-bundled-drill.sh`
repeats the database, OpenBao and storage failovers in Compose.

## Consequences

- Hosts must reach each other on 2379, 2380, 5432, 8008, 8200, 8201, 8888
  and 18888; the witness on the etcd and OpenBao ports only. Amended
  2026-12-21 (pentest, F3: the witness, where nobody had run
  `bastionos ha firewall`, left etcd open to the network): every
  `bastionos apply` of the three machines sets the nftables table that
  keeps these ports to the peers, this host and its Docker networks,
  unless `bastionos ha firewall off` was run there.
- A hard loss of the active host costs about a minute (Patroni's leader
  TTL, then the lease); a clean stop costs seconds.
- Operators with their own PostgreSQL, OpenBao and storage keep
  `compose.ha-hosts.yaml` (ADR-0143); `ha init` refuses an external
  OpenBao.
- Not covered: HAProxy spreading the load in Ultimate across two hosts;
  premium modules with their own databases follow the shared PostgreSQL.
