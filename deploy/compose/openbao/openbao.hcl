# Bundled OpenBao of the Compose test stack (ADR-0051). NOT FOR PRODUCTION.
#
# Persistent: integrated storage (raft) on the "openbao-data" volume, so
# account secrets, AppRoles and Transit keys survive a restart of the
# container or of the machine.
#
# Unsealed automatically at every start with a key kept on this machine
# (seal "static", deploy/compose/.secrets/openbao_unseal_key from
# scripts/dev-secrets.sh). Whoever can read that file and the volume can
# read every secret: acceptable for a test stack only. In production, use an
# OpenBao operated by its own team, unsealed by an HSM or a cloud KMS
# (compose.external-openbao.yaml, docs/integrations/OPENBAO.md).

storage "raft" {
  path    = "/openbao/file"
  node_id = "openbao"
}

# Plain HTTP on the private Compose network only (the port is not
# published), as before.
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

seal "static" {
  current_key_id = "compose-1"
  current_key    = "file:///run/secrets/openbao_unseal_key"
}

api_addr      = "http://openbao:8200"
cluster_addr  = "http://127.0.0.1:8201"
disable_mlock = true
ui            = false
