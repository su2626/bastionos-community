# ADR-0043: Access relay (an Internet-facing point of entry that is only a relay)

- Status: Accepted (2026-11-19);
  not implemented
- Date: 2026-11-19
- Backlog: P2, access point for external users
- Builds on: [ADR-0042](0042-site-connectors.md) (links that only dial
  out), [ADR-0005](0005-gateway-authorization.md) (internal identities),
  [ADR-0027](0027-panic-mode.md) (panic mode)

## Context

External users (suppliers, contractors) reach the bastion from the
Internet. The product owner does not want the central BastionOS exposed:
no port opens towards it. He asked for a light point of entry, exposed in
its place, and set its rules (2026-11-18):

- It is only a relay: no accounts, no rights, no secrets.
- External users' accounts and rights stay on the central BastionOS.
- A fully compromised relay must yield no credential and no session
  content.
- Only external accounts come in through it, never an administrator.
- Its link can be cut at once, and by the targeted freeze of panic mode.
- Recordings stay central. The relay has no administration interface;
  its state shows in the central console.

## Decision

- **Two programs.**
  - The **relay** (`access-relay`) runs where the Internet reaches it. It
    listens for users (HTTPS and SSH ports) and for the central BastionOS
    (link port).
  - The **entry** (`relay-entry`) runs with the central BastionOS. It
    dials out to each relay and keeps that link open. The central
    BastionOS accepts no connection from the relay's network.
- **The relay carries bytes it cannot read.**
  - A user's connection is one opaque stream, passed to the entry through
    the link. The relay never ends TLS or SSH.
  - HTTPS ends on the entry, with the certificate of the public name. Its
    private key is at the central BastionOS only.
  - SSH ends on the central SSH gateway, with its host key.
  - The relay holds one secret: the key of its own link. It has no
    database, no OpenBao access, no object storage, no state to back up.
- **The link.**
  - SSH, as for site connectors, with pinned keys on both sides and no
    shared secret:
    - The relay is the server. Its host key is made at its first start;
      an administrator copies its fingerprint into the console when
      declaring the relay. The entry refuses any other key.
    - The entry is the client, with a key of its own whose public half the
      console shows. The relay is started with that public key
      (`BASTION_RELAY_CENTRAL_KEYS`) and accepts no other client.
  - The relay opens one channel per user connection, of type `web` or
    `ssh`, with the user's address. The entry accepts nothing else, and
    the relay accepts no channel and no request from the entry besides
    keepalives.
  - Keepalive every 15 s. A link silent for 45 s is closed by either
    side. The entry dials again, waiting 1 s to 30 s.
  - While a relay holds no link, it closes users' connections at once.
- **What the entry does with a stream.**
  - `ssh`: it connects to the SSH gateway's entry listener
    (`BASTION_SSH_ENTRY_ADDR`, internal mTLS, identity `entry` only),
    names the relay and the user's address on one line, then copies
    bytes.
  - `web`: it ends TLS, then passes the request to the console's web
    server with `X-Bastion-Entry: <relay id>`, after removing any copy of
    that header the user sent.
  - It maps each channel type to that one destination. Nothing in a
    stream chooses where it goes.
  - `connector`: a site gateway's link that reached the relay's HTTPS
    port asking for `bastionos-connector/1`, which the relay tells from a
    browser by the ClientHello alone. The entry ends TLS and passes the
    link to the SSH gateway's listener behind the front (amended
    2026-12-17, [ADR-0142](0142-site-gateways-through-external-access-portals.md)).
- **Only external accounts come in.**
  - A member of an organization can be marked **external**
    (`org_members.external`). An external member holds no administrative
    role: giving one a role, or marking a member who has one, is refused.
    Roles that would come through a group are ignored for an external
    member, so that a group's role never reaches them. Members of the
    system organization administer the installation and cannot be
    external.
  - A session opened through a relay is marked with it, for its whole
    life.
    - Sign-in is refused unless the user is an external member of at
      least one organization, and has a second factor or signs in
      through the organization's identity provider, which answers for
      it.
    - The session sees only the organizations where the user is
      external.
    - A session opened inside is refused through a relay, and a relay's
      session is refused inside.
  - The marker only restricts. A request that carries it wrongly loses
    rights; a request from a relay cannot lose it, because the entry sets
    it. No trust in the user's network is needed.
  - The SSH gateway says in its authorization request that the
    connection came through a relay, and which. The control plane then
    applies the same rule, whatever the authentication method.
  - Break-glass and platform administration are refused through a relay.
- **The control plane decides and records.**
  - Relays are declared in the console, **per organization**: name,
    address of the link port, fingerprint of the relay's key, status
    (`active`, `disabled`). Declaring, changing or deleting one needs
    `organization:update`; reading them, `assets:read`. A session through
    a relay sees only the relay's organization, where the user must be an
    external member.
  - The entry dials the active relays of the active organizations. Each
    entry replica reports its own links (`relay_links`, one row per
    replica); a link counts while its replica reported it in the last
    90 s.
  - The entry asks the control plane which relays to dial (internal
    mTLS) and reports the links it holds every 30 s. A disabled or
    deleted relay is dropped at the next report, and its users'
    connections end with the link.
  - The console shows each relay as connected while an entry has
    reported it in the last 90 s, with the number of users' connections.
  - Declaring, changing, disabling a relay, a link refused for a wrong
    key, and each sign-in refused through a relay are audited. Access
    decisions and connections record the relay they came through.
  - Panic mode ([ADR-0027](0027-panic-mode.md)), when implemented,
    disables relays with the same switch: the targeted freeze of an
    organization or of external access cuts the links.
- **Limits at the relay**, before anything reaches the central BastionOS:
  - Connections per address and per minute, concurrent connections per
    address and in total (configurable, with defaults). An IPv6 /64
    counts as one address, at the relay and for the sign-in attempts at
    the control plane (amended 2026-12-04, F2).
  - A connection that sends nothing for 10 s is closed.
- **Fail closed until each part exists.** The relays, the entry and the
  gateway's entry listener came first, with every sign-in through a relay
  refused. Then SSH (migration 0044):
  - Through a relay that is not active, or of an organization that is
    not, sign-in is refused before the password is checked
    (`RELAY_REFUSED`, audited as a refused sign-in with the relay).
  - Anyone but an external member of the relay's organization with a
    second factor (an inside account, an installation administrator, an
    external member without an authenticator) is answered like a wrong
    password, and audited with the reason: from outside, an inside
    account's password cannot be tried.
  - The session is marked with the relay (`sessions.relay_id`). Only the
    gateway accepts it, and only for connections through that relay
    (the gateway names it in each connection request); the console never
    does. An inside session is refused through a relay.
  - Each connection looks for its target in the relay's organization
    only, checks again that the relay is active, the user still external
    there and not frozen by panic mode ([ADR-0046](0046-panic-mode-implementation.md)),
    and records the relay (`connections.relay_id`, and
    the access decision's audit event).
  - Then the console (web access, no migration). A request that carries
    `X-Bastion-Entry` names the relay it came through:
    - The relay must be active, and the operation one of a closed list:
      signing in and out, the second factor, the session, the user's own
      preferences and second-factor state, the organizations (the
      relay's only), the user's permissions, platforms, their targets,
      terminal tickets for them, and their own connections. Anything
      else is refused (`RELAY_REFUSED`); an operation in another
      organization's path is not found.
    - Signing in follows the SSH rules above: an external member of the
      relay's organization with a second factor; anyone else is answered
      like a wrong password.
    - Single sign-on through a relay (migration 0045) is off until the
      organization opens a provider to its relays (`through_relays`,
      provider by provider, off by default), and works only through a
      relay that has a public name (`public_name`, a host name with an
      optional port, the one external users type). The provider sends
      the browser back to `https://<public name>/api/v1/auth/sso/callback`,
      which the organization registers at the provider (the **Relays**
      page shows it). A login started through a relay remembers it
      (`sso_logins.relay_id`) and finishes only through that relay; a
      login started inside finishes only inside. Nobody is created from
      outside: only a user already linked to the provider comes in, and
      only if the relay check above allows them (external member of the
      relay's organization, not an installation administrator, not
      frozen). The provider's second factor stands when the provider is
      trusted for it (`mfa: provider`); otherwise the user's own TOTP is
      required, and a user without one is refused. Each refusal is
      audited with its reason and the relay.
    - A relay's key belongs to one relay of the installation, whatever
      the organization (`RELAY_KEY_TAKEN`): the entry tells relays apart
      by their key, so a second declaration of the same relay would take
      some of its connections, in another organization's name.
    - Only a session opened through that relay is accepted, and at each
      request its user must still be allowed (relay active, external,
      not frozen); otherwise the request is not authenticated. A session
      opened inside, or through another relay, is not accepted.
    - A terminal ticket opens only through the relay of the session that
      asked for it (the SSH gateway names the relay the WebSocket came
      through), in the relay's organization, and records the relay on
      the connection. A shell or a file browser only: ad hoc runs, live
      views and shared sessions do not open through a relay.
    - A marker without a relay opens nothing at the gateway.
    - The closed list holds for the whole public listener, not only for
      the API's own routes: a marked request that the server would route
      to any other handler (health, version, what an Enterprise build
      adds beside the API, such as SCIM) is refused (`RELAY_REFUSED`)
      before it reaches that handler (amended 2026-12-04 after the
      penetration test of the relay, F1).
- **External members who have a portal come in through it only**
  (amended 2026-12-19, after the pentest of the 1.6.0 stack, A4-1: an
  external member signed in to the central console directly, set up
  their authenticator app there and made an API token).
  - A user who is an external member of an organization that has a
    portal (declared, whatever its status), and an inside member of no
    organization, works through the portal only
    (`bastionos_user_portal_only`, migration 0103). From inside, their
    sign-in (password, directory, single sign-on, the SSH gateway) is
    answered like a wrong password and audited with the reason
    `external_portal_only`; their sessions opened inside (before the
    portal, or before they were marked external) end at the next
    request; their API tokens are refused.
  - A user who is also an inside member of another organization keeps
    working from inside: an insider, not someone the portal shields the
    central BastionOS from.
  - Without a second factor, an external member sets one up through the
    portal: the sign-in opens a session that reaches only the
    authenticator app's set-up (`enroll`), even where the installation
    does not require a second factor. A session through a portal is never
    complete without one. The SSH gateway still sends them to the console
    for it.
- **Several of each.** Each entry replica dials each relay. A relay
  spreads users' connections over the links it holds. Several relays
  behind one name are each dialled.

## Consequences

- The central BastionOS opens no inbound port for external access. A
  firewall rule that lets the entry reach the relay's link port is all
  it takes.
- A compromised relay can refuse or cut connections, see who connects
  from where and how much, and lie about users' addresses. It cannot
  read or change a session, cannot sign in as anyone, and reaches two
  listeners of the central BastionOS that accept external accounts only.
  - Addresses reported by a relay are recorded as such. They never meet
    a rule's source addresses: through a relay, an allow limited to
    source addresses does not hold and a deny limited to them does
    (amended 2026-11-22 after the internal penetration test, PT-01).
- **The public certificate is the weak point to watch.** Whoever holds
  the relay's address can ask a certificate authority for a certificate
  of the public name with an HTTP or TLS challenge, then read web
  sessions. The deployment guide therefore asks for:
  - CAA records that name one authority, with `validationmethods=dns-01`
    and the account (RFC 8657), where the authority supports them.
  - Watching certificate transparency for the public name.
  - HSTS on the public name (the entry sends it).
  - SSH is not concerned: clients pin the gateway's host key.
- External users with a local or directory password need a second
  factor: without one they set it up through the portal first (amended
  2026-12-19). Whoever holds such a user's password before they set up
  their app can set it up from the Internet, as from inside before: give
  them their first password by another channel and let it expire soon.
- The database gateway is not reached through a relay at first.
- Delivery in steps, each its own change: external members and marked
  sessions; relay, entry and SSH; web access and the Relays page.

## Edition

Community: reaching the bastion safely is part of the core.
