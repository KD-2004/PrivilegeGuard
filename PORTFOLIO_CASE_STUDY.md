# PrivilegeGuard — Portfolio Case Study

## Problem Statement & Architecture Decisions
Static SSH passwords and shared database accounts eliminate accountability and survive employee offboarding. PrivilegeGuard addresses `P01–P25` by integrating **JumpServer CE `v4.10.22`**, **OpenBao `2.1.0`**, **Wazuh `4.10.5`**, and **GLPI `11.0.14`** around a secret-redacted FastAPI orchestrator.

## Integration Challenges Resolved
1. **JumpServer CE Community Boundaries:** Replaced paid Enterprise ticketing/vault plugins with GLPI 11 `Timeline/Validation` polling and OpenBao KV v2 + JumpServer `PrivateToken` REST automation.
2. **OpenBao `-dev` Restart Orphan Roles (`RB-14`):** Added `/api/leases/reconcile` and a `60s` scheduler calling `pg_terminate_backend` + `DROP ROLE` via `bao_admin` whenever a volatile OpenBao restart drops lease metadata while ephemeral PostgreSQL roles remain alive.
3. **Wazuh JSON Rule Matching (`RB-18`):** Updated `local_rules.xml` (`100100–100120`) to match `<decoded_as>json</decoded_as>` so Rule `100101` (`level 12`) fires in `wazuh-logtest`, indexes into Wazuh Indexer, and escalates into GLPI incidents.
4. **Live Linux SSH Password Sync:** `POST /api/credentials/{id}/rotate` updates OpenBao KV v2, updates the JumpServer asset account secret, and rotates the live Linux target via `sudo -S -k chpasswd` without ever exposing plaintext passwords in APIs, logs, or React DOMs.
