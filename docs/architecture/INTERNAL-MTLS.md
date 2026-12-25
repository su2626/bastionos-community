# Internal mTLS between components

Status: **implemented** (EP-PLAT-04). Decisions: [ADR-0005](../adr/0005-gateway-authorization.md).

## 1. Model

- Every Go component holds a certificate from the **internal CA** whose only
  `spiffe://` URI SAN is its identity:

  | Component | SPIFFE ID |
  |---|---|
  | control plane | `spiffe://<trust-domain>/controlplane` |
  | SSH gateway | `spiffe://<trust-domain>/gateway/ssh[/<instance>]` |
  | database gateway | `spiffe://<trust-domain>/gateway/db[/<instance>]` |
  | relay entry ([ADR-0043](../adr/0043-access-relay.md)) | `spiffe://<trust-domain>/entry[/<instance>]` |
  | premium module ([ADR-0075](../adr/0075-premium-modules-and-module-grants.md)) | `spiffe://<trust-domain>/module/<id>` |

  The trust domain defaults to `bastionos` (`BASTION_INTERNAL_TLS_TRUST_DOMAIN`).
- **Authorization is by identity, not by host name.** The control plane's
  internal listener (`BASTION_INTERNAL_ADDR`, default `:8443`) accepts only
  `gateway/ssh`, `gateway/db` and `entry` (and their instance sub-paths);
  the entry may only ask which relays to dial. The SSH gateway's entry
  listener (`BASTION_SSH_ENTRY_ADDR`) accepts only `entry`. Gateways
  accept a server only if it is exactly `controlplane`. A valid certificate
  for another identity, a prefix look-alike (`gateway/sshx`), another trust
  domain, another CA, a certificate without the right key usage
  (serverAuth/clientAuth) or no certificate at all are rejected (tested).
- TLS 1.3 only. Certificate, key and CA bundle are files re-read when they
  change (checked at most every 5 s): short-lived certificates rotate
  without restart; if a new file is unreadable, the previous material keeps
  being used and the readiness check `internal-tls` fails once the
  certificate in use has expired.
- With Compose, `scripts/dev-secrets.sh` makes the authority and the
  certificates for ten years. `bastionos apply` and `bastionos upgrade` run
  it, and it makes again those with less than two years left, one-year ones
  of 1.6.4 and earlier included, with the same keys: the previous and the new
  ones accept each other, and running components read the new ones
  (`scripts/certificates-renewal-test.sh`). Their keys sit on the same host
  and never change by themselves, so a shorter life would protect nothing.
  A host that joined a cluster has no authority key (ADR-0150): see
  [HA-TWO-HOSTS](../deployment/HA-TWO-HOSTS.md#certificates).
- The internal listener carries the gateway ↔ control plane API. Today it
  exposes `GET /internal/v1/whoami` (returns the verified caller identity);
  gateways use it as their `controlplane-mtls` readiness check. The gRPC
  `GatewayControl` service ([API-AND-EVENTS](API-AND-EVENTS.md#3-internal-grpc-gateway--control-plane-p1-draft))
  will use the same TLS configuration.
- The public HTTP port (8080: API, health) is unchanged; it is not used
  between components once internal mTLS is enabled.

## 2. Configuration

| Variable | Component | Meaning |
|---|---|---|
| `BASTION_INTERNAL_TLS_CERT_FILE`, `_KEY_FILE`, `_CA_FILE` | all | PEM certificate (chain), key, internal CA bundle. All three or none |
| `BASTION_INTERNAL_TLS_TRUST_DOMAIN` | all | SPIFFE trust domain (default `bastionos`) |
| `BASTION_INTERNAL_ADDR` | control plane | internal listener (default `:8443`) |
| `BASTION_CONTROLPLANE_INTERNAL_URL` | gateways | `https://` URL of the internal listener |

**Compose** (development): `scripts/dev-secrets.sh` creates a development
CA and the three certificates in `deploy/compose/.secrets/internal-tls/`
(git-ignored, CA key `0600` and never mounted); mTLS is always on.

**Helm**: `internalTLS.enabled=true` with one `kubernetes.io/tls` Secret per
component (`tls.crt`, `tls.key`, `ca.crt`). The control-plane Service gets
port `internal` (8443) and the NetworkPolicy opens it to the gateways only.
Example with cert-manager and a CA issuer `bastionos-internal-ca`:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: bastionos-ssh-gateway-tls}
spec:
  secretName: bastionos-ssh-gateway-tls
  duration: 24h
  renewBefore: 8h
  privateKey: {algorithm: ECDSA, size: 256, rotationPolicy: Always}
  usages: [digital signature, server auth, client auth]
  uris: ["spiffe://bastionos/gateway/ssh"]
  commonName: ssh-gateway
  issuerRef: {name: bastionos-internal-ca, kind: Issuer}
```

(same for `controlplane` with `spiffe://bastionos/controlplane` and
`db-gateway` with `spiffe://bastionos/gateway/db`). OpenBao PKI can issue the
same certificates (role with `allowed_uri_sans`).

## 2b. Between replicas of the SSH gateway

Live views (ADR-0036, ADR-0037) of a connection another replica holds are
relayed to it ([ADR-0038](../adr/0038-view-relay-between-gateways.md)):

| Variable | Meaning |
|---|---|
| `BASTION_GATEWAY_INSTANCE` | the replica's name (default: the host name; Helm: the pod's name) |
| `BASTION_GATEWAY_PEER_ADDR` | peer listener, for example `:8444`; mTLS, SSH gateway identities (and their instances) only |
| `BASTION_GATEWAY_PEER_URL` | `https://` address the other replicas reach it at (Helm: the pod's IP); set with `BASTION_GATEWAY_PEER_ADDR` |

The gateway sends its instance and peer URL to the control plane with every
call (`X-Bastion-Gateway-Instance`, `X-Bastion-Gateway-Peer`): routing data
recorded on its connections, not credentials. The certificate of the SSH
gateway needs both `serverAuth` and `clientAuth`. The Helm NetworkPolicy
opens the peer port between SSH gateway pods only. Compose:
`deploy/compose/compose.ha.yaml` adds a second replica.

## 3. Limits

- mTLS authenticates components; it does not replace per-request
  authorization of users (decisions, connection tickets: ADR-0005).
- In Helm, internal mTLS is opt-in until the gateway ↔ control plane gRPC API
  exists (P1 SSH flow), at which point it becomes mandatory for gateways.
- Revocation relies on short certificate lifetimes (no CRL/OCSP).

## 4. Tests

`libs/go/platform/mtls/mtls_test.go`: gateway → control plane accepted with
instance sub-path; rejection matrix (§1); unusable own material refused at
start (no SPIFFE ID, two IDs, wrong trust domain, expired, wrong CA);
rotation of client and server certificates without restart. Compose: the
gateways' readiness includes `controlplane-mtls` (smoke test in CI).
