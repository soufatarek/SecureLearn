# Least-privilege policy for the AppRole used by Vault Agent: read-only, only our paths.
path "secret/data/securelearn/*" {
  capabilities = ["read"]
}
path "secret/metadata/securelearn/*" {
  capabilities = ["list"]
}
