# Dynamic Finance Database Read-Only Policy (POL-004 / POL-007)
path "database/creds/finance-readonly" {
  capabilities = ["read"]
}

path "sys/leases/lookup" {
  capabilities = ["update"]
}
