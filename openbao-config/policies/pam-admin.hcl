# PAM Administrator Policy — allows managing secrets engines and revoking leases
path "sys/leases/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

path "database/config/*" {
  capabilities = ["create", "read", "update", "list"]
}

path "database/roles/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

path "database/creds/*" {
  capabilities = ["read"]
}

path "secret/metadata/identityforge/*" {
  capabilities = ["list", "read"]
}

path "secret/data/identityforge/*" {
  capabilities = ["create", "read", "update"]
}
