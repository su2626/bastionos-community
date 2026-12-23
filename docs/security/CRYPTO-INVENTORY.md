# BastionOS — cryptographic inventory

What the core uses cryptography for, with which algorithm and key, where
the key lives, and how it is replaced today. It is taken from the code of
this repository; the paths name where to check. It answers OWASP ASVS 5.0
V11.1 (inventory, key management, migration plan), and states what is not
done yet.

## Algorithms and keys

| Use | Algorithm and parameters | Key or secret, and where it lives | Code |
|---|---|---|---|
| Local passwords | Argon2id, 64 MiB, t=3, p=4, random salt, PHC string; older parameters are re-hashed at sign-in | None (salted hash in PostgreSQL) | `services/controlplane/internal/auth/password.go` |
| Session and CSRF tokens | 32 random bytes (`crypto/rand`) each; the session token is stored as SHA-256 | None (the token is the secret; only its digest is stored) | `services/controlplane/internal/auth/auth.go` |
| MFA recovery codes | 120 random bits, single use, stored as SHA-256 (unsalted: the input is random, not a password) | None | `services/controlplane/internal/mfa/mfa.go` |
| TOTP seeds and RADIUS shared secret | `BASTION_MFA_SEAL=local`: AES-256-GCM, random nonce, purpose bound as associated data. `openbao`: Transit key `mfa-seeds` | A 32-byte key file given by the operator, or OpenBao Transit | `services/controlplane/internal/mfa/seal.go`, `internal/service/mfaseal.go` |
| Security keys and passkeys | WebAuthn (signatures of the authenticator, verified by the server) | Private key in the user's authenticator | `services/controlplane/internal/mfa` |
| SSH keys of users (sign-in to the SSH gateway) | Ed25519, ECDSA P-256/P-384/P-521, RSA from 2048 bits with SHA-2; a key made by the console is an Ed25519 key of the browser's WebCrypto | Private key held by the user alone; public key in PostgreSQL | `services/controlplane/internal/sshkey`, `web/src/lib/sshKeys.ts` |
| Account secrets (passwords, SSH keys), directory, SSO and export secrets | OpenBao KV v2 (`bastionos-kv`), encrypted by OpenBao's storage barrier (AES-256-GCM) | OpenBao; unseal key or auto-unseal of the installation | `libs/go/platform/openbao` |
| Session recordings | Tink streaming AEAD AES-GCM-HKDF, one data key per recording, metadata as associated data (envelope encryption) | Data key wrapped by the Transit key `recordings` (OpenBao); its ciphertext travels with the object | `libs/go/platform/recording` |
| Audit trail | SHA-256 hash chain per organization; checkpoints signed with Ed25519 | Transit key `audit-checkpoints` (type `ed25519`), never exported | `services/controlplane/internal/audit`, `internal/vault/signer.go` |
| Licenses | Ed25519 signatures, verified against public keys built into the binary | Private keys held by the vendor, outside the product | `libs/go/license` |
| Release artifacts | cosign keyless signatures (Sigstore, GitHub Actions OIDC) on images and bundles; an Ed25519 key for air-gapped bundles | No long-lived key for keyless signing; the air-gap key is the operator's | `.github/workflows/ci.yml`, `deploy/airgap/README.md` |
| Console HTTPS (Compose) | TLS 1.2 minimum; in TLS 1.2 only ECDHE with AES-GCM or ChaCha20-Poly1305; TLS 1.3 | Certificate of the operator, Let's Encrypt, or a self-signed ECDSA P-256 one (trials) | `deploy/compose/tls/start.sh` |
| Control plane ↔ gateways | Mutual TLS, TLS 1.3 only, peers checked against the internal CA and their expected identity | Internal CA and service certificates, files of the installation | `libs/go/platform/mtls` |
| Gateways → database targets | TLS 1.2 minimum when the target offers it; verified in mode `verify-full` (see exceptions) | Target's CA given by the operator; client certificates issued by the OpenBao PKI role `db-client` (EC P-256, 5 to 15 minutes) | `services/db-gateway/internal/dbcore`, `deploy/compose/openbao/bootstrap.sh` |
| SSH gateway | SSH host key and the keys generated for rotation: Ed25519; key exchange, ciphers and MACs are the defaults of `golang.org/x/crypto/ssh` | Host key file of the installation; account keys in OpenBao KV | `libs/go/platform/sshkey`, `services/controlplane/internal/inventory/rotation.go` |
| Backups | GnuPG symmetric, AES-256, S2K iterated and salted with SHA-512 (65,011,712 iterations), integrity protected | Passphrase chosen by the operator, never stored with the backup | `scripts/backup-passphrase.sh` |

Random values all come from `crypto/rand`. Symmetric encryption written in
this repository is authenticated (GCM or Tink streaming AEAD); no code here
implements a cipher or a hash of its own.

## Exceptions imposed by the target protocols

The gateways sign in to the targets with the mechanisms the targets ask
for. Some of them are built on MD5, SHA-1 or unauthenticated modes. They
are used only on the target side, with the secret of the account held in
OpenBao, never for the users' own sign-in nor for data at rest. Each one is
marked `#nosec` with its reason in the code.

| Protocol | Weak primitive | When it is used | Code |
|---|---|---|---|
| Oracle O5LOGON (11g verifier) | SHA-1 verifier, MD5 session key derivation, AES-CBC with the protocol's fixed IV | When the Oracle server offers the 11g verifier only | `libs/go/platform/o5logon` |
| MySQL `mysql_native_password` | SHA-1 | When the account uses this plugin; `caching_sha2_password` is spoken too and should be preferred | `services/db-gateway/internal/mysql/auth.go` |
| PostgreSQL `md5` password exchange | MD5 | Only when the server asks for it; SCRAM-SHA-256 is spoken too and should be preferred | `services/db-gateway/internal/pg/auth.go` |
| MongoDB SCRAM-SHA-1 | MD5 password digest, SHA-1 | When the server does not offer SCRAM-SHA-256 | `services/db-gateway/internal/mongo/auth.go` |
| Database targets in TLS mode `prefer` or `require` | Server certificate not verified (as libpq does) | Unless the asset is set to `verify-full` | `services/db-gateway/internal/dbcore/life.go` |
| RDP targets | Certificate pinned by fingerprint rather than verified against a CA; NTLM inside CredSSP (NLA) is spoken by the remote desktop stack, not by code of this repository | Targets that require NLA | `services/ssh-gateway/internal/proxy/rdpcert.go` |
| RADIUS second factor (Enterprise) | RADIUS hides the code with MD5 and the shared secret (RFC 2865) | When RADIUS is configured; the exchange is implemented by the Enterprise build, the core only seals the shared secret | `services/controlplane/internal/radius` |

Where a stronger mechanism exists on the target (SCRAM-SHA-256,
`caching_sha2_password`, `verify-full`, Oracle's 12c verifier), configure
the target for it: BastionOS then uses it.

## Rotation today

| Key or secret | How it is replaced today |
|---|---|
| Secrets of privileged accounts (passwords, SSH keys) | Rotated by BastionOS, on demand or on a schedule (rotation, Secrets Autopilot) |
| Database client certificates | Issued per connection by OpenBao PKI, valid for minutes |
| Let's Encrypt certificate of the console | Renewed automatically by the HTTPS front |
| SSH keys of users | Replaced by their user in the console; removed by a new password |
| Sessions | Expire (idle and absolute lifetimes); revoked on password change |
| OpenBao Transit keys (`recordings`, `mfa-seeds`, `audit-checkpoints`) | Manual: an operator can rotate them in OpenBao (`bao write -f bastionos-transit/keys/<name>/rotate`); older versions keep decrypting and verifying. No automatic period is set |
| Local MFA seal key file | Manual. There is no re-encryption tool: seeds sealed under the previous key can no longer be opened, and their users enrol again |
| Internal CA and service certificates, operator-provided console certificate | Manual, by the operator, before they expire |
| AppRole secret IDs, PostgreSQL password, object storage keys | Static until the operator changes them |
| SSH host key of the gateway | Manual; clients see a changed host key (see `docs/deployment/DEPLOYMENT-AND-HA.md`) |
| License verification keys | Replaced with a release of the product |
| Backup passphrase | Chosen by the operator for each installation; old backups keep their passphrase |

## Not done yet

- **No automatic rotation of long-lived keys.** The Transit keys have no
  `auto_rotate_period`, AppRole secret IDs do not expire, and the internal
  CA, the PostgreSQL password and the object storage keys are replaced by
  hand. There is no documented schedule.
- **No re-encryption on rotation.** Recordings and sealed seeds stay under
  the key version that encrypted them; nothing rewraps them.
- **No post-quantum migration plan.** Ed25519, ECDSA P-256 and ECDHE are
  not quantum-resistant. TLS 1.3 connections made by the Go services may
  negotiate the hybrid X25519MLKEM768 key exchange when the peer offers it
  (a default of the Go toolchain, not a setting of BastionOS); signatures,
  SSH and the data encrypted at rest under asymmetric trust have no
  planned replacement. Symmetric encryption is AES-256 throughout.
- **No formal key management policy** (owners, lifetimes, compromise
  procedure) beyond this inventory and the backup and restore guide.
- **No FIPS-validated module** is claimed: the code uses Go's standard
  library, `golang.org/x/crypto` and Tink.
