# BastionOS controlplane policy (generated: controlplane openbao policy --component controlplane).
# KV v2 mount: bastionos-kv, Transit mount: bastionos-transit.
# PKI mount: bastionos-pki, role: db-client (database client certificates, optional).
# SSH mount: bastionos-ssh (SSH certificates, optional).
# Review before applying; BastionOS never writes policies itself (ADR-0018).

# privileged account secrets, per organization (write-only API, response-wrapped delivery to gateways)
path "bastionos-kv/data/orgs/*" {
  capabilities = ["create", "read", "update", "delete"]
}

# secret versions and removal of an account
path "bastionos-kv/metadata/orgs/*" {
  capabilities = ["read", "list", "delete"]
}

# destroy superseded secret versions
path "bastionos-kv/destroy/orgs/*" {
  capabilities = ["update"]
}

# create and inspect the recording key
path "bastionos-transit/keys/recordings" {
  capabilities = ["read", "update"]
}

# decrypt a recording data key for replay
path "bastionos-transit/decrypt/recordings" {
  capabilities = ["update"]
}

# create and inspect the audit signing key
path "bastionos-transit/keys/audit-checkpoints" {
  capabilities = ["read", "update"]
}

# sign audit chain checkpoints
path "bastionos-transit/sign/audit-checkpoints" {
  capabilities = ["update"]
}

# verify audit chain checkpoints
path "bastionos-transit/verify/audit-checkpoints" {
  capabilities = ["update"]
}

# create and inspect the key of TOTP seeds
path "bastionos-transit/keys/mfa-seeds" {
  capabilities = ["read", "update"]
}

# encrypt a user's TOTP seed at enrolment
path "bastionos-transit/encrypt/mfa-seeds" {
  capabilities = ["update"]
}

# decrypt a TOTP seed to check a code
path "bastionos-transit/decrypt/mfa-seeds" {
  capabilities = ["update"]
}

# issue the client certificate of one database connection from its database's authority, response-wrapped for the gateway (ADR-0090, ADR-0091)
path "bastionos-pki/issuer/+/issue/db-client" {
  capabilities = ["update"]
}

# create the client certificate authority of a database when an administrator sets it up (ADR-0091)
path "bastionos-pki/issuers/generate/root/internal" {
  capabilities = ["update"]
}

# show a database's authority, and remove it with the database (ADR-0091)
path "bastionos-pki/issuer/+" {
  capabilities = ["read", "delete"]
}

# read a database's authority certificate (ADR-0091)
path "bastionos-pki/issuer/+/json" {
  capabilities = ["read"]
}

# remove a database's authority key with the database (ADR-0091)
path "bastionos-pki/key/+" {
  capabilities = ["delete"]
}

# issue the key and SSH certificate of one connection from its organization's authority, response-wrapped for the gateway (ADR-0120)
path "bastionos-ssh/issue/+" {
  capabilities = ["update"]
}

# create an organization's SSH certificate authority when an administrator sets it up (ADR-0120)
path "bastionos-ssh/issuers/import/+" {
  capabilities = ["update"]
}

# read the public key of an organization's SSH certificate authority (ADR-0120)
path "bastionos-ssh/issuer/+" {
  capabilities = ["read"]
}

# set the role that signs with an organization's SSH certificate authority (ADR-0120)
path "bastionos-ssh/roles/+" {
  capabilities = ["create", "update"]
}

# inspect own token TTL
path "auth/token/lookup-self" {
  capabilities = ["read"]
}

# renew own token
path "auth/token/renew-self" {
  capabilities = ["update"]
}

# revoke own token at shutdown
path "auth/token/revoke-self" {
  capabilities = ["update"]
}

# preflight check of these capabilities
path "sys/capabilities-self" {
  capabilities = ["update"]
}
