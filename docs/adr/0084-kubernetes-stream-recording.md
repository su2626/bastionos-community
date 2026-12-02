# ADR-0084: Recording the streams of Kubernetes exec and attach

- Status: Accepted
- Date: 2026-11-21
- Amends: [ADR-0072](0072-kubernetes-gateway.md) (Kubernetes clusters
  through the database gateway), whose `exec` and `attach` streams were
  relayed unrecorded
- Builds on: [ADR-0023](0023-session-recordings.md) (session recordings),
  [ADR-0048](0048-shared-services-lost.md) and
  [ADR-0052](0052-recordings-kept-over-a-gateway-restart.md) (uploads
  retried, recordings kept over a restart)

## Context

Through the Kubernetes listener of the database gateway, each request is
recorded as a kubectl-like command before the cluster sees it (ADR-0072).
The command of an `exec` is recorded too, but what the shell in the
container prints crosses an upgraded stream the gateway relayed without
reading it. `kubectl exec -it pod -- sh` is a shell on a production
workload: an auditor expects to replay it as they replay an SSH session.

kubectl upgrades `exec` and `attach` to one of two protocols:

- **WebSocket** with a channel subprotocol (`v4.channel.k8s.io`,
  `v5.channel.k8s.io`): each message starts with its channel (0 stdin,
  1 stdout, 2 stderr, 3 status, 4 terminal size). kubectl uses it by
  default since 1.30 (falling back to SPDY when the upgrade fails), and API
  servers have accepted it for years.
- **SPDY/3.1**: multiplexed streams whose headers are zlib-compressed, the
  stream types named in them.

## Decision

1. **The SSH gateway's recorder is shared** (`libs/go/platform/sessionrec`):
   an encrypted file per channel with a fresh OpenBao data key, uploaded to
   object storage, reported to the control plane, retried, and settled at
   the next start when the gateway stopped first. The SSH gateway uses it
   unchanged; the database gateway records with it the streams of its
   Kubernetes listener. The control plane accepts the recordings of a
   database gateway for its Kubernetes connections only.
2. **One recording per stream**, numbered from 1 within its connection (a
   connection is a token and an address, ADR-0072), at most 10,000. It is
   a terminal recording: what the container prints on stdout and stderr,
   and the sizes the user's terminal reports (channel 4). Its command is
   the request's record (`exec pods/web-1 -n prod -c app -- sh`), with the
   same redactions. What the user types on stdin is not recorded, as for
   SSH sessions.
3. **The gateway reads the stream as it passes**: it keeps of the offered
   subprotocols the channel protocols, drops the WebSocket extensions (so
   frames stay uncompressed), and reads the frames of both directions on
   their way, in whatever pieces they come. The bytes cross unchanged.
4. **Fail closed.** With recording enabled, a stream the gateway cannot
   read is refused before the cluster sees it: SPDY (kubectl older than
   1.30, or one told not to use WebSocket), base64 subprotocols, an answer
   in another protocol or with compression. A stream whose recording cannot
   start is refused (503); one whose recording fails is cut. kubectl 1.30
   and later need nothing: they try WebSocket first.
5. **Configuration** is the SSH gateway's: `BASTION_S3_*`,
   `BASTION_RECORDING_DIR` and `BASTION_SESSION_RECORDING` (`required`
   refuses to start without a bucket). Without object storage and with
   `auto`, streams are relayed unrecorded, their command recorded, as
   before. Compose records them; Helm requires a bucket for the Kubernetes
   listener unless `dbGateway.recording.required` is false.

## Consequences

- An exec shell is replayed in the console like an SSH session, from the
  connection's recordings; retention (ADR-0082) applies to it.
- kubectl older than 1.30 cannot open exec or attach through BastionOS
  while recording is on; its message says which version to use.
- The database gateway needs object storage and the recording data key
  (its OpenBao policy already grants it) to serve exec.
- Live view of exec streams is not part of this decision.

## Alternatives

- **Read SPDY too**: a second, multiplexed protocol with compressed headers
  to parse for clients that kubectl's own default has left behind.
- **Translate SPDY to WebSocket in the gateway**: more code on the path of
  every stream, for the same old clients.
- **Record stdin as well**: what users type includes passwords typed at
  prompts; SSH sessions do not record it either.
