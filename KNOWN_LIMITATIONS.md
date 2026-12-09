# Known Limitations & Edition Boundaries

This document transparently lists every technical boundary, community-edition limitation, and unresolved container scan finding in the **IdentityForge** release.

## 1. Module & Feature Limitations

- **`Z14` — External Multi-IdP Identity Brokering (Partially Implemented):** Keycloak `26.8.2` operates as the authoritative enterprise Identity Provider, federating Samba AD via LDAP and brokering SSO across Nextcloud (SAML 2.0), Grafana (OIDC), and the Employee Portal (OIDC + PKCE). A second standalone external SAML/OIDC IdP container is not separately deployed.
- **`P13` — Direct PostgreSQL TCP Video Session Recording (Unsupported in Free Edition):** Linux SSH sessions brokered through JumpServer CE KoKo (`:2222`) produce full downloadable asciicast video replays (`GET /api/sessions/{id}/replay`). Direct TCP PostgreSQL protocol video recording requires JumpServer Enterprise Edition's DB proxy. Database sessions are instead audited via SQL/lease metadata (`recording_supported: false`) combined with OpenBao ephemeral role tracking (`v-token-*`).
- **JumpServer CE Native ITSM & Vault Sync:** Native ITSM ticketing and external vault backends require JumpServer Enterprise Edition. PrivilegeGuard bridges GLPI 11 HLAPI TicketValidations and OpenBao KV/Database secrets externally via JumpServer's REST `PrivateToken` API.

## 2. Environment & Scope Boundaries

- **Educational Laboratory:** IdentityForge simulates **Nexora Technologies** using synthetic employee records (`employees_20` / `employees_500`) and an isolated `.nexora.test` / `localhost` virtual environment. It is **not** intended for direct internet-facing production deployment without external KMS/HSM unsealing, production TLS PKI, and hardened container base images.
- **Transferable Knowledge:** Concepts implemented with midPoint, Keycloak, OPA, OpenBao, JumpServer CE, and Wazuh transfer directly to commercial IAM/PAM platforms (SailPoint IdentityIQ, CyberArk, Microsoft Entra ID), but do not imply direct production experience with those proprietary vendors.
- **Compliance Mapping Scope:** References to ISO/IEC 27001:2022, NIST SP 800-53 Rev 5, CIS Controls v8, and Zero Trust principles are educational control mappings, **not** formal third-party compliance certifications.

## 3. Container Vulnerability Scan Findings

Offline Trivy (`aquasec/trivy:0.58.2`) scans across all 19 unique lab container images reported **136 Critical** and **3,567 High** findings concentrated in upstream base images (primarily `nextcloud:31.0.14-apache` with 53 Critical / 1,776 High and `jumpserver/jms_all:v4.10.22` with 25 Critical / 531 High), while `openpolicyagent/opa:1.23.0-static` reported `0` Critical / `0` High and custom builds (`identityforge-samba-ad`, `identityforge-linux-web-01`) reported `0` Critical / `2` High. Python (`pip-audit`, 84 packages) and npm (`npm audit` across all 4 frontends) reported `0` vulnerabilities at release time.
