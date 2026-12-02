# ADR-0038: Live views relayed between SSH gateway replicas

- Status: Accepted (2026-11-19)
- Date: 2026-11-19
- Builds on: [ADR-0036](0036-live-monitoring.md) (live monitoring),
  [ADR-0037](0037-session-sharing.md) (session sharing),
  [INTERNAL-MTLS](../architecture/INTERNAL-MTLS.md)

## Context

A live view (monitoring or a shared session's join) is served by the
gateway that holds the connection: only it has the channel's output and
input. With several SSH gateway replicas behind one address (Helm runs two
by default), the console's WebSocket reaches any replica. Two problems:

- **A view reaching another replica fails.** ADR-0036 and ADR-0037 refuse
  it (`CONNECTION_ELSEWHERE`) when the replicas have distinct mTLS
  identities. With the Helm chart's single certificate for all replicas,
  the control plane cannot tell them apart: it lets the other replica
  redeem the ticket, which then finds no such connection and ends the
  view (`CONNECTION_ENDED`), a misleading answer.
- The roadmap's HA work (P2) asks that losing or adding a replica be a
  normal event; a view that works only by luck of routing is not.

The event catalog planned a NATS subject for live output. NATS carries no
authentication between components yet, and live output is as sensitive as
a recording; a direct mTLS link between replicas reuses what is already
authenticated and keeps the output off any bus.

## Decision

- **Each gateway replica has an instance name and a peer address.**
  `BASTION_GATEWAY_INSTANCE` (default: the host name, the pod's name in
  Kubernetes) and `BASTION_GATEWAY_PEER_URL` (`https://` address other
  replicas reach it at; Helm sets the pod's IP). The gateway sends both with
  every call to the control plane, which records them on the connections it
  opens (`connections.gateway_instance`, `gateway_peer`, migration 0034).
  They are routing data, not credentials: replicas share one mTLS identity
  and are equally trusted.
- **Redemption by another replica relays.** When the ticket's connection
  is held by the same gateway identity but another instance, the control
  plane redeems it and answers the holder's peer URL. A view of a
  connection held by another identity is still refused.
- **The replica that received the view keeps its life**: heartbeats,
  control changes, end and audit, exactly as ADR-0036 and ADR-0037. It
  opens a WebSocket to the holder's **peer listener**
  (`BASTION_GATEWAY_PEER_ADDR` and `BASTION_GATEWAY_PEER_URL`, set
  together: `:8444` in Helm and in `compose.ha.yaml`, off for a single
  gateway; mTLS, SSH gateway identities only) and passes it the view's ID. The holder asks the control
  plane (`POST /internal/v1/gateway/views/relay`) whether that view is
  started, not ended, and of a connection it holds; then it serves the view
  as it would to a browser, and the relaying replica passes the messages
  on. For a join, the relaying replica forwards the invitee's keys only
  while they have control, and tells the holder each change of control;
  the holder applies the same checks before its channel (ADR-0037). The
  holder reads a change of control apart from the keys, which may wait for
  the typing lock: a withdrawal takes effect at once and refuses any key
  still waiting.
- **Ends**: the holder ends the relayed view when the connection ends (the
  relaying replica records `connection_ended`); the relaying replica ends
  it for every other reason and closes the link.

## Consequences

- Monitoring and sharing work whichever replica the console reaches. The
  link between replicas carries output already recorded; it is
  authenticated both ways and never leaves the internal network.
- The NetworkPolicy opens the peer port between SSH gateway pods only.
- A replica lost while relaying ends the view (`client_disconnected` on
  the holder side, the browser's view ends); losing the holder ends the
  connection anyway (ARCHITECTURE §7).
- Database cancel requests keep relying on client affinity (ADR-0032).

## Edition

Community.
