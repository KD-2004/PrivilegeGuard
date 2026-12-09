# Dynamic HR Database Read-Only Policy
path "database/creds/hr-readonly" {
  capabilities = ["read"]
}

path "sys/leases/lookup" {
  capabilities = ["update"]
}
