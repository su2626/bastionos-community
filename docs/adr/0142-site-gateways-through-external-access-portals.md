# ADR-0142: Site gateways through the external access portals

- Status: Accepted (2026-12-17)
- Date: 2026-12-17
- Amends: [ADR-0042](0042-site-connectors.md) (the link),
  [ADR-0043](0043-access-relay.md) (what a relay carries)
- Builds on: [ADR-0134](0134-site-connectors-on-443.md) (links on 443,
  the gateway's listener behind the HTTPS front)

The site gateway is the program ADR-0042 calls the site connector; the
external access portal is the access relay of ADR-0043. Their technical
names (`site-connector`, `access-relay`, `relay-entry`, `BASTION_CONNECTOR_*`,
`BASTION_RELAY_*`) do not change.

## Context

A site gateway dials the central BastionOS: on port 443 of the console's
name since ADR-0134, or on the gateway's own port 8022. Either way the
central BastionOS takes connections from the Internet, while the external
access portal exists so that it takes none: the portal stands in a DMZ, and
the central relay entry dials out to it. An installation that uses both
keeps an inbound port for the site gateways alone. The product owner asked
(2026-12-17) that a site gateway may link to a portal, which passes the link
to the central BastionOS over the link the entry already holds, so that the
central BastionOS has no inbound port at all. Linking directly stays
possible.

## Decision

- **The site gateway does not change its protocol.**
  - It dials the portal's public name on its HTTPS port, with the same TLS
    handshake as on the console's 443: application protocol (ALPN)
    `bastionos-connector/1`, then its token, then SSH with the roles
    reversed (ADR-0042).
  - `BASTION_CONNECTOR_GATEWAY` takes several addresses, comma-separated:
    two portals, or a portal and the console's own name. Link *n* goes to
    address *n* first and moves to the next one after each failure. Each
    address is checked against its own name, and the site's proxy is
    chosen per address. `BASTION_CONNECTOR_LINKS` must be at least the
    number of addresses.
- **The portal tells a site gateway from a browser, and reads nothing
  else.**
  - On its HTTPS port, the portal reads the TLS ClientHello, sent in clear
    by any client, and looks for `bastionos-connector/1` in its protocols.
    It never answers the handshake: it passes everything it read, then the
    rest, in a channel of type `connector@bastion-os.com` instead of
    `web@bastion-os.com`, with the address it saw.
  - Anything that is not a ClientHello, or does not come whole within the
    10 s a connection has to speak, goes in a web channel as before. The
    ClientHello is read up to 16 KiB.
  - The portal holds no certificate, token or key of a site gateway, and no
    new setting: a portal with no HTTPS port carries no site gateway.
- **The relay entry ends the TLS, as the console's front does.**
  - `BASTION_ENTRY_CONNECTOR_GATEWAY` (`ssh-gateway:8024` in compose, empty
    by default) turns it on; it needs the certificate of the public name
    (`BASTION_ENTRY_WEB_CERT_FILE`), which site gateways check like
    browsers. Unset, the entry refuses connector channels, and site
    gateways that dial a portal are not linked.
  - The entry ends TLS with that certificate, offering only
    `bastionos-connector/1`, and closes a channel whose client agreed on
    nothing else.
  - It then opens the SSH gateway's listener behind the HTTPS front
    (`BASTION_SSH_CONNECTOR_PROXIED_ADDR`, ADR-0134), sends a PROXY header
    (version 2) naming the address the portal reported, and speaks TLS
    checked against the internal authority with the identity
    `ssh-gateway`, as Traefik does on 443.
  - Nothing else changes at the gateway: the token is checked by the
    control plane, the site gateway's host key is required after the first
    use, a refusal says nothing of why, the allow list of the site holds,
    and the gateway reports the links it holds.
- **Several portals.** Each entry replica dials each portal, a portal
  spreads the site gateways' links over the links it holds, and a site
  gateway that lists several portals keeps its links when one is down.
- **The direct link stays.** Port 443 of the console's name and port 8022
  work as before. An installation that takes site gateways through portals
  only may close them: leave `BASTION_TLS_CONNECTORS` empty and do not
  publish 8022.

## Consequences

- With portals for external users and for site gateways, the central
  BastionOS opens no inbound port: the entry dials out, and the portals'
  firewall rules are the only ones the Internet meets.
- A compromised portal can refuse or cut site gateways' links, see which
  addresses link and how much they carry, and lie about a site gateway's
  address. It cannot read the token or the sessions (TLS ends at the
  entry, the target's SSH at the gateway), cannot pose as a site gateway
  (token and pinned host key), and cannot send a link anywhere but the
  gateway's listener: the entry maps the channel type to that one place.
- Addresses reported by a portal reach the gateway's PROXY listener and its
  limits per address, as the front's addresses do: a portal that lies can
  get its own addresses shut out, nothing more. They are recorded as
  reported.
- The relay entry sees a link's token and the start of SSH in clear in its
  memory, as Traefik does on 443. It is part of the central stack and
  stores nothing of a link.
- Whoever reaches a portal's HTTPS port can try site gateway tokens there,
  as on the console's 443: the gateway's limits apply (one line of 512
  bytes in 10 s, failures per address), besides the portal's own limits on
  connections. The portal's idle limit does not close a link: the gateway
  sends a keepalive every 15 s.
- Disabling a portal, deleting it, or the targeted freeze of panic mode
  that cuts its links, also cuts the site gateways that link through it
  alone. A site gateway that must survive it lists another portal or the
  console's own name.
- The public certificate of a portal now also protects the site gateways'
  tokens: the CAA records and certificate transparency watch of ADR-0043
  matter for them too.
- Helm: the relay entry's value is not exposed yet, as the gateway's
  listener behind the front is not (ADR-0134).

## Edition

Enterprise Basic, as site gateways and portals (ADR-0111): the code is in
the Enterprise builds of the portal, the relay entry and the site gateway.
