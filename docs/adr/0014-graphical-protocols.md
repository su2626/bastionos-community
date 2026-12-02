# ADR-0014: RDP/VNC through Apache Guacamole guacd

- Status: Accepted (2026-11-17)
- Amended by: [ADR-0067](0067-remote-desktops-through-guacd.md) (in the SSH gateway, official image, the gateway records)
- Date: 2026-11-17

## Context
RDP and VNC are required for parity. Writing an RDP stack is a multi-year
effort with a large attack surface.

## Decision
A `graphical-gateway` Go service brokers browser sessions (Guacamole protocol
over WSS) and authorization/credentials exactly like other gateways, and
drives an unmodified **guacd** (Apache-2.0, FreeRDP Apache-2.0) as a sidecar
container in the same pod, reachable only on localhost. Recordings use
guacd's session recording, encrypted and uploaded by our gateway.
Native RDP client access (`.rdp` file through an RDP proxy) is evaluated in
P3 separately.

## Alternatives considered
- Own RDP implementation: unrealistic.
- Full Apache Guacamole web app (Java): duplicate auth model and UI.

## Consequences
We ship guacd images built from upstream sources with our hardening and keep
their NOTICE files. P3 scope.
