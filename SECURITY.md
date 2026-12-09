# Security Policy — IdentityForge

## Scope & Intended Use

IdentityForge is a self-hosted enterprise IAM laboratory simulating **Nexora Technologies** using exclusively **synthetic employee data** and isolated `.nexora.test` local virtual networks.

## Credential & Secret Hygiene

1. **Zero secrets in source control:** Private TLS keys, `.env` runtime files, database backups containing credentials, and JumpServer session recordings are excluded by `.gitignore`.
2. **Vault-first secrets:** Runtime database credentials and service secrets are brokered by **OpenBao** (`vault.nexora.test`), using dynamic PostgreSQL roles with automatic TTL lease revocation.
3. **Never expose secrets in APIs or UI:** PrivilegeGuard APIs and dashboards return credential lease metadata (`lease_id`, `expires_at`, `role_name`, `status`) and strictly omit stored passwords, private keys, or raw tokens.
4. **Short-lived tokens:** Access tokens in Keycloak are configured with short lifespans (5 minutes for interactive clients, 5 minutes for service accounts), complemented by explicit session revocation and OIDC/SAML logout propagation.
5. **Local network isolation:** Administration consoles (midPoint, Keycloak, JumpServer, OpenBao, Wazuh, GLPI) bind exclusively to localhost/private virtual bridge networks behind NGINX TLS termination using the local Nexora Root CA.

## Reporting Issues

If you discover a security flaw or credential leakage vector in any IdentityForge component, open a private security advisory or log an incident following the operational runbooks in `documentation/runbooks/`.
