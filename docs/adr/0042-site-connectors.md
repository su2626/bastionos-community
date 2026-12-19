# ADR-0042: Site connectors (remote gateways that only dial out)

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Backlog: P2, remote gateways at a customer's site
- Builds on: [ADR-0040](0040-zones-and-jump-hosts.md) (zones),
  [ADR-0038](0038-view-relay-between-gateways.md) (gateway replicas)

## Context

A service provider runs one central BastionOS and administers servers at
its customers' sites. Those sites accept no inbound connection and no
VPN. A jump host (ADR-0040) does not help: the central gateway cannot
reach it either. The product owner asked for a gateway placed at the
site that calls the central one, and for it to be safe.

## Decision

- **A site connector is a small program at the site.**
  - It dials out to the central SSH gateway and keeps that link open.
  - The gateway reaches the site's assets through the link.
  - It needs no inbound port, no VPN, no database and no access to
    OpenBao or to object storage.
- **A zone is reached through a jump account or through a connector**,
  one or the other. Assets, accounts, policies, recordings and command
  control do not change: they stay on the central BastionOS.
- **The connector only carries encrypted streams.**
  - The gateway runs SSH to the target inside a channel of the link,
    exactly as through a jump host.
  - The connector never sees a credential, a command or a recording.
  - The target's host key is checked by the gateway as for any asset, so
    a connector that sends the stream elsewhere is refused.
- **The link.**
  - The connector opens TLS to the gateway's connector listener
    (`BASTION_SSH_CONNECTOR_ADDR`, off by default) and checks the
    gateway's certificate against the system's authorities or the one it
    is given (`BASTION_CONNECTOR_CA_FILE`).
  - It then sends its token on one line (`BASTION-CONNECTOR/1 <token>`).
    The gateway asks the control plane who it is and answers `OK` or
    `NO`, never why.
  - The gateway reads its certificate again when the files change, so a
    renewal needs no restart.
  - Inside TLS, the two speak SSH with the roles reversed: the connector
    is the server, with a host key of its own made at its first start,
    and the gateway is the client.
  - The gateway opens `direct-tcpip` channels. The connector accepts
    nothing else: no shell, no command, no forwarding back.
  - The link can also come on 443 through the console's HTTPS front, and
    through a site's HTTP proxy (amended 2026-12-16,
    [ADR-0134](0134-site-connectors-on-443.md)), and through an external
    access portal, so that the central BastionOS opens no port (amended
    2026-12-17, [ADR-0142](0142-site-gateways-through-external-access-portals.md)).
  - The gateway sends a keepalive every 15 s. A connector that loses the
    link dials again, waiting 1 s to 30 s between attempts.
- **Two proofs of identity.**
  - The token is made by the control plane when the connector is
    created or when an administrator asks for a new one. It is shown
    once, and only its SHA-256 is stored.
  - The connector's host key is trusted on first use and then required.
    A stolen token used from another machine is refused
    (`connector_host_key_mismatch`), and audited.
  - An administrator clears the trusted key when the connector is
    reinstalled.
- **The connector limits where it dials.**
  - `BASTION_CONNECTOR_ALLOW` is required: networks with ports, such as
    `10.20.0.0/16:22,10.20.5.4:2222`.
  - A destination outside the list is refused by the connector and
    logged there. A compromised central BastionOS reaches only what the
    site agreed to.
  - Names are resolved at the site, then the addresses are checked.
- **The control plane decides and records.**
  - The grant of a connection to an asset of such a zone names the
    connector. It is refused when the connector is disabled
    (`connector_unavailable`), or when the gateway does not say that it
    serves connectors (`connector_unsupported`: the database gateway,
    previous versions).
  - Each gateway reports the connectors it holds every 30 s. The answer
    names those to drop: disabled, deleted, or given a new token. The
    console shows a connector as connected while a gateway has reported
    it in the last 90 s.
  - Creating, changing, disabling a connector, a new token, a first key
    trusted and a refused key are audited.
  - Connectors need the asset permissions (`assets:read`,
    `assets:write`), like zones.
- **Several gateway replicas.** A link ends on one replica. The
  connector opens `BASTION_CONNECTOR_LINKS` links (2 by default). A
  connection that reaches a replica holding no link to the connector
  fails with a message that says so. Relaying to the replica that holds
  one, over the peer listener of ADR-0038, is the next step.

## Consequences

- A site is added with one outbound TLS connection, and nothing of the
  site's is stored there: losing the connector's machine loses a token
  and a key, both replaced from the console.
- The connector listener is a port of the central BastionOS open to the
  sites. Before the token it accepts one line of at most 512 bytes
  within 10 s, and attempts are limited per address.
- A compromised connector can cut sessions or refuse them. It cannot
  read or change them, and cannot reach the central BastionOS beyond its
  own link.
- With several gateway replicas and no relay yet, a share of connections
  fails until the next step. Installations with one gateway are not
  concerned.
- The database gateway does not go through connectors yet.

## Edition

Community: reaching the assets is part of the core.
