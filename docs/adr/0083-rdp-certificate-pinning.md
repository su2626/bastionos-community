# ADR-0083: RDP certificates trusted on first use, then required

- Status: Accepted
- Date: 2026-11-21
- Amends: [ADR-0067](0067-remote-desktops-through-guacd.md) (remote desktops
  through guacd), which did not check RDP certificates
- Builds on: the SSH host keys trusted on first use (migration 0011)

## Context

guacd reaches an RDP server through a loopback forward that the SSH gateway
opens (ADR-0067). FreeRDP therefore sees `127.0.0.1` and a random port, not
the server's name: checking the certificate against a CA and the name
cannot work, and ADR-0067 set `ignore-cert`. Anyone between the gateway and
the desktop could then read the session and the account's password sent
by CredSSP (threat T41). Windows servers mostly present certificates they
made themselves, so a CA check would refuse most of them anyway.

## Decision

- **The gateway reads the certificate itself.** Before guacd's connection,
  it opens one of its own to the desktop, by the same route (direct, jump
  host or site connector). It sends the X.224 Connection Request asking for
  TLS, CredSSP and CredSSP with Early User Authorization, then performs the
  TLS handshake and takes the SHA-256 of the server's DER certificate.
- **Trusted on first use, then required**, as SSH host keys are. The
  fingerprint goes to the control plane
  (`POST /internal/v1/gateway/connections/{id}/rdp-certificate`, rdp
  connections being set up only). The first one seen for an asset is kept
  in `assets.rdp_certificate` (migration 0068) and audited
  (`rdp_certificate.trusted`). Afterwards another fingerprint fails the
  connection (`rdp_certificate_mismatch`, `409 CERTIFICATE_MISMATCH`).
- **guacd checks the same certificate.** It is given `ignore-cert=false`,
  `cert-tofu=false` and `cert-fingerprints=sha256:<fingerprint>`: FreeRDP
  accepts only that certificate on its own connection, so a man in the
  middle of guacd's connection, after the gateway's check, is refused too.
  A guacd that does not ask for `cert-fingerprints` (before 1.6.0) is
  refused rather than told to ignore the certificate.
- **No downgrade.** guacd gets the security the server selected in the
  gateway's negotiation, `nla` for CredSSP and `tls` for TLS, not `any`. A
  server that offers only standard RDP security, which has no certificate,
  is refused (`rdp_tls_unavailable`).
- **Administrators forget what was trusted.** An asset shows the SHA-256
  of its trusted SSH host key and of its RDP certificate.
  `PATCH /orgs/{org}/assets/{id}` with `forget_ssh_host_key` or
  `forget_rdp_certificate` clears one: the next connection trusts what the
  host presents. The change is audited. The console's asset page has a
  *forget* button for each, behind a confirmation. Until now an SSH host
  key could not be forgotten at all.

## Consequences

- A renewed certificate refuses the desktop until an administrator forgets
  the old one. Windows renews its self-signed RDP certificate every six
  months or so, so an administrator who sees a mismatch checks the server
  and forgets the old fingerprint. A certificate issued by a CA the
  customer runs is renewed less often, and can be checked the same way.
- Each desktop opens one more TCP connection to the server, for the probe.
- The first connection to an asset trusts whatever answers, as for SSH. An
  administrator can compare the fingerprint shown on the asset's page with
  the server's (`Get-ChildItem Cert:\LocalMachine\"Remote Desktop"`).
- Not tested against a real Windows server or with a real FreeRDP
  connection in this repository: the probe and guacd's parameters are
  tested, and the form of the fingerprint follows FreeRDP 2.11, the version
  in guacd 1.6.0.

## Alternatives considered

- **CA check by FreeRDP.** Fails on the loopback name, and on most
  self-signed Windows certificates.
- **Pinning given by the administrator only.** Safer for the first
  connection, but every Windows asset would need a fingerprint copied by
  hand before any desktop opens; trust on first use is what SSH does, and a
  pinned fingerprint can still be checked on the asset's page.
- **guacd's own `cert-tofu`.** guacd forgets what it trusted when its
  container restarts, and each gateway replica would trust separately.
