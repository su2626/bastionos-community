# ADR-0134: Site connectors on port 443 and through a site's proxy

- Status: Accepted (2026-12-16)
- Date: 2026-12-16
- Amends: [ADR-0042](0042-site-connectors.md) (the link)
- Builds on: [ADR-0096](0096-console-address-and-https.md) (the console's HTTPS front)

## Context

A site connector dials the central SSH gateway on a port of its own
(8022). Many sites let out only HTTPS, often only through their proxy:
a port other than 443 must be opened by the customer's network team,
and a site without direct access to the Internet cannot link at all.
Comparable products take their agents' links on 443, multiplexed with
the web interface, and go through an HTTP proxy. The product owner asked
for both (2026-12-16).

## Decision

- **The connector asks for its own protocol.** Its TLS handshake offers
  the application protocol (ALPN) `bastionos-connector/1`. A gateway
  reached directly ignores it; nothing else in the link changes (token
  line, SSH with the roles reversed, keepalives, host key, `ALLOW`).
- **The console's HTTPS front sends those connections to the gateway.**
  Traefik (`compose.tls.yaml`) holds a TCP router
  `HostSNI(<console name>) && ALPN(bastionos-connector/1)` on 443:
  - It ends TLS with the console's certificate, so a connector checks the
    same public certificate as a browser (Let's Encrypt: no CA file at
    the site), and dials the console's name on 443.
  - It opens TLS again to the gateway, checked against the internal
    authority (name `ssh-gateway`), and puts a PROXY header (version 2)
    first, which names the connector's address.
  - Every other connection goes to the console as before. The console's
    rule becomes `HostRegexp(^<name>$)`: Traefik gives a TCP router with a
    precise name precedence only over HTTP routers without one; the
    certificate of Let's Encrypt is asked for the name explicitly.
  - Traefik offers `bastionos-connector/1` besides its own protocols.
  - `BASTION_TLS_CONNECTORS` (default `ssh-gateway:8024`, a list for
    replicas, empty for none) names where the links go.
- **The gateway has a listener behind the front.**
  `BASTION_SSH_CONNECTOR_PROXIED_ADDR` (`:8024` in
  `compose.enterprise.yaml`) serves the same links with the same
  certificate, after a PROXY header (versions 1 and 2). It is never
  published: it believes the header, and refuses a connection without
  one (10 s, at most 128 waiting). The limits per address of ADR-0042 and
  the logs use the address the header names.
- **Through an external access portal** (amended 2026-12-17,
  [ADR-0142](0142-site-gateways-through-external-access-portals.md)): the
  relay entry plays the front's part for the links a portal carries, and
  passes them to the same listener.
- **The direct port stays.** `BASTION_SSH_CONNECTOR_ADDR` (8022) still
  works, for sites already configured and installations whose front is
  not Traefik.
- **Through a site's proxy.**
  - `BASTION_CONNECTOR_PROXY` (`http://` or `https://`, host and port)
    names an HTTP proxy. The connector asks it `CONNECT <gateway>` and
    then speaks TLS to the gateway through it: the proxy sees only the
    gateway's name and encrypted bytes, and the gateway's certificate is
    still checked by the connector.
  - Without it, `HTTPS_PROXY` and `NO_PROXY` are followed; `direct`
    ignores them.
  - Basic authentication with `BASTION_CONNECTOR_PROXY_USER` and
    `BASTION_CONNECTOR_PROXY_PASSWORD_FILE`. Credentials in the URL are
    refused, as any secret given inline. An `https://` proxy is checked
    against the system's authorities or `BASTION_CONNECTOR_PROXY_CA_FILE`.
  - Only the link goes through the proxy. The site's assets are dialled
    directly, still only within `BASTION_CONNECTOR_ALLOW`.
  - A proxy that ends TLS itself (inspection) breaks the link, since the
    gateway's certificate no longer matches: the site exempts the
    console's name from inspection.

## Consequences

- A site needs only HTTPS out to the console's name, possibly through its
  proxy: the same rule as for a browser.
- Traefik sees the connector's token and the start of SSH in clear in its
  memory, as it sees the console's traffic. It is part of the central
  stack; it stores nothing of a link.
- Other fronts (HAProxy, nginx `stream`, a cloud load balancer) can do
  the same: choose by ALPN, end TLS, open TLS to the gateway's port 8024
  with a PROXY header. Without that, sites keep dialing 8022.
- Helm keeps the direct listener only until the ingress does the same.
- On a Community installation the Traefik route exists but the gateway
  does not listen on 8024: a connector is refused, as before.

## Edition

Enterprise Basic, as site connectors (ADR-0111). The front's route is in
the public compose files and does nothing without the Enterprise gateway.
