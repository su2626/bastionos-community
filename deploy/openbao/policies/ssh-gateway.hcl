# BastionOS ssh-gateway policy (generated: controlplane openbao policy --component ssh-gateway).
# Review before applying; BastionOS never writes policies itself (ADR-0018).

# check what a delivered credential wraps before unwrapping it
path "sys/wrapping/lookup" {
  capabilities = ["update"]
}

# unwrap credentials delivered by the control plane
path "sys/wrapping/unwrap" {
  capabilities = ["update"]
}

# a data key for each recording
path "bastionos-transit/datakey/plaintext/recordings" {
  capabilities = ["update"]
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
