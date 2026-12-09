#!/usr/bin/env bash
set -eu

export BAO_ADDR="${OPENBAO_ADDR:-http://127.0.0.1:8200}"
export BAO_TOKEN="${OPENBAO_TOKEN:-NexoraOpenBaoDevToken2026!}"

echo "[openbao-bootstrap] Waiting for OpenBao at ${BAO_ADDR}..."
for _ in $(seq 1 30); do
  if bao status >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

# Enable audit logging (stderr/file)
bao audit enable file file_path=/openbao/logs/audit.log || true

# Ensure KV v2 secrets engine is enabled at secret/
bao secrets enable -path=secret kv-v2 || true

# Store baseline non-secret-exposed metadata & sample managed service passwords
bao kv put secret/identityforge/assets/linux-web-01 username="jms-operator" password="ChangeMeJumpAsset2026!" owner="EMP-0001"
bao kv put secret/identityforge/assets/linux-app-01 username="jms-operator" password="ChangeMeJumpAsset2026!" owner="EMP-0001"
bao kv put secret/identityforge/assets/linux-db-01  username="jms-operator" password="ChangeMeJumpAsset2026!" owner="EMP-0001"
bao kv put secret/identityforge/assets/linux-backup-01 username="jms-operator" password="ChangeMeJumpAsset2026!" owner="EMP-0005"
bao kv put secret/identityforge/services/automation service_id="automation-service" client_secret="NexoraAutoSvc2026!" owner="EMP-0001"

# Load HCL policies
for pol in /openbao/policies/*.hcl; do
  name="$(basename "${pol}" .hcl)"
  bao policy write "${name}" "${pol}"
done

# Enable PostgreSQL dynamic database secrets engine
bao secrets enable database || true

FIN_USER="${FINANCE_DB_ADMIN_USER:-bao_admin}"
FIN_PASS="${FINANCE_DB_ADMIN_PASSWORD:-NexoraFinanceDb2026!}"
HR_USER="${HR_DB_ADMIN_USER:-bao_admin}"
HR_PASS="${HR_DB_ADMIN_PASSWORD:-NexoraHrDb2026!}"

bao write database/config/postgres-finance \
  plugin_name=postgresql-database-plugin \
  allowed_roles="finance-readonly" \
  connection_url="postgresql://{{username}}:{{password}}@postgres-finance:5432/finance_db?sslmode=disable" \
  username="${FIN_USER}" \
  password="${FIN_PASS}"

bao write database/roles/finance-readonly \
  db_name="postgres-finance" \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT nexora_finance_ro TO \"{{name}}\";" \
  revocation_statements="SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}'; REASSIGN OWNED BY \"{{name}}\" TO \"${FIN_USER}\"; DROP OWNED BY \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";" \
  default_ttl="30m" \
  max_ttl="2h"

bao write database/config/postgres-hr \
  plugin_name=postgresql-database-plugin \
  allowed_roles="hr-readonly" \
  connection_url="postgresql://{{username}}:{{password}}@postgres-hr:5432/hr_db?sslmode=disable" \
  username="${HR_USER}" \
  password="${HR_PASS}"

bao write database/roles/hr-readonly \
  db_name="postgres-hr" \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}'; GRANT nexora_hr_ro TO \"{{name}}\";" \
  revocation_statements="SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}'; REASSIGN OWNED BY \"{{name}}\" TO \"${HR_USER}\"; DROP OWNED BY \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";" \
  default_ttl="30m" \
  max_ttl="2h"

echo "[openbao-bootstrap] Completed dynamic PostgreSQL secrets configuration."
