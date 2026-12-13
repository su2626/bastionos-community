# ADR-0123: Guest links to a shared session

- Status: Accepted (2026-12-12)
- Date: 2026-12-12
- Amends: [ADR-0037](0037-session-sharing.md) (session sharing: "the
  invitation is bound to an identity, never a link")
- Builds on: [ADR-0036](0036-live-monitoring.md) (live view through the
  gateway that holds the connection), [ADR-0038](0038-view-relay-between-gateways.md)
  (views relayed between replicas), [ADR-0071](0071-session-watermark.md)
  (watermark)

## Context

Sharing (ADR-0037) invites another member of the organization by username.
The case it leaves out is the most common one in support work: the person
to show the session to has no account. A contractor, the vendor's support
engineer, a colleague of another team: today an administrator must create
them an account, give it MFA, and remove it afterwards, or the user shares
their screen through a video call, outside the bastion, unrecorded.

The owner of the product asked for it (12/12): the user invites someone
with a temporary link; the guest only watches, unless the user chooses to
let them type; the user cuts the guest off whenever they want.

ADR-0037 refused links on purpose: a link can leak, and whoever holds it
sees what the session shows. This decision keeps that risk small enough
to accept, and lets an organization refuse it.

## Decision

- **A guest invitation is an invitation without a user.** It is a row of
  `connection_shares` with no `user_id` and a `guest_name` (1 to 64
  characters, given by the user: "Jean, Acme support"). Same connection
  rules: only the connection's user creates it, on an active SSH or Telnet
  connection; observe (default) or control; 5 to 120 minutes (default 30),
  never beyond the connection's expiry; revoked by the user or by an
  administrator who may terminate sessions. At most 5 guest invitations in
  force per connection. `POST /orgs/{orgId}/connections/{connectionId}/guest-shares
  {name, mode?, expires_in_minutes?}` returns the invitation and the
  link's secret, once. Migration 0092.
- **The link carries a secret, in the fragment.** `https://<console>/guest#<token>`,
  where the token is the organization's ID and 32 random bytes, encoded as
  tickets are; only its SHA-256 is stored (`guest_token_hash`). The
  fragment never reaches a server, a proxy log or a `Referer`. The guest
  page moves it to the tab's `sessionStorage` and removes it from the
  address bar.
- **The link opens in one browser only.** The first browser that opens it
  claims it (`POST /guest/claim`) and receives a second secret, the claim,
  kept in the tab; only its hash is stored, with when and from which
  address the link was opened. The same link opened anywhere else is
  refused (`409 GUEST_LINK_USED`): a link forwarded or found after use is
  worth nothing, and the user sees that it was opened, when, and from
  where.
- **The user admits the guest.** A claimed link waits in a lobby until the
  user clicks **Admit** in the sharing pane, which shows the guest's name
  and the address the link was opened from (`POST /orgs/{orgId}/shares/{shareId}/admit`).
  Refusing is revoking. Only an admitted guest gets a join ticket
  (`POST /guest/tickets`, single use, 30 seconds), which the gateway
  redeems exactly as a member's (ADR-0037, ADR-0038).
- **Control is the user's choice, bounded by the organization.** A member
  invitee types only when their own access allows it (ADR-0037); a guest
  has no access of their own, so that rule cannot apply. A guest types
  while the invitation's mode is `control` **and** the organization allows
  guests to be given control. The organization's setting
  `guest_shares` is `off` (no guest links), `observe` (guests only watch)
  or `control` (the user may let them type), default `control`, changed
  with `org:update` and audited. Lowering it ends what it no longer
  allows at the next heartbeat. Everything else of ADR-0037 holds: a
  guest's keys go through the same path as the user's, with the same
  command policies, line by line, only while control holds; the gateway
  is unchanged.
- **Cutting off.** Revoking ends the guest's view at the gateway's next
  heartbeat (about 5 seconds), like a member's; so do expiry, the end of
  the connection, a freeze (panic mode) of the connection or its user,
  and the organization's setting. Taking back control is immediate for
  the next line.
- **Who typed what.** The guest has no user ID: `commands.typed_by` and
  the gateway's attribution carry the invitation's ID, which the control
  plane accepts only for a guest invitation of that same connection. The
  command list names them "<guest name> (guest)".
- **Audit.** The actor of a guest's events is `{type: "guest", id: <share
  ID>, display: <guest name>}`. New events: `session.share.guest_invited`
  (by the user), `session.share.guest_opened` (with the address),
  `session.share.guest_refused` (a second browser, with its address),
  `session.share.guest_admitted`. `joined`, `left`, `control_granted`,
  `control_withdrawn` and `revoked` are reused, with `data.guest_name`.
- **Public routes, held back.** `/guest/claim`, `/guest/state` and
  `/guest/tickets` take `{token, claim}` and no session; they count against
  the sign-in limit of the client address, given back when the token and
  claim are right, so a guest's polling never locks them out while guesses
  are held back. An unknown, revoked or expired link answers the same
  `404`. `Cache-Control: no-store`.
- **What the guest sees.** The guest page shows the user who invited them,
  the target (`account@asset`), the right they have and until when, then
  the terminal. The watermark (ADR-0071), when the organization has it,
  carries "<guest name> (guest)", the target and the time.

## Consequences

- An organization that does not want links sets `guest_shares` to `off`:
  existing links stop working and guests in a session are cut off within
  seconds.
- A link that leaks *before* the guest opens it can be claimed by whoever
  holds it; the user still sees the name of the address before admitting,
  and admits nobody they did not expect. The page tells the user to send
  the link through a channel they trust.
- A guest who closes their tab loses the claim: they must ask for a new
  link. This is the price of a link that only one browser can use.
- Guests are not users: no account, no MFA, no access policy of their
  own. What protects the session is the user's own decision, the lobby,
  the short validity, the organization's setting and the command policies.
- Remote desktops (RDP, VNC) have no live view (ADR-0067): they cannot be
  shared with a member or a guest yet. That is a separate decision, on
  guacd's own join of a running connection.

## Edition

Community, like the rest of session sharing (ADR-0037): it is the same
path through the same gateway, and helping someone on a session is not an
enterprise-only need. The organization's setting and the audit come with
it in every edition.
