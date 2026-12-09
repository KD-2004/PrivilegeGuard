# JumpServer Community Edition Boundaries & Verification

- **Available in CE (Self-Hosted):** Asset inventory, system users, SSH terminal brokering, SSH session recording, REST API `/api/v1/`.
- **Excluded from CE (Enterprise-only):** Built-in ITSM ticketing approvals, external HashiCorp/OpenBao credential provider sync, enterprise SSO extensions, native DB protocol video recording.
- **PrivilegeGuard Integration:** GLPI handles ITSM request/approval tickets, OpenBao handles KV + dynamic PostgreSQL leases, and PrivilegeGuard synchronizes time-limited authorizations into JumpServer CE while explicitly marking non-SSH sessions as `recording_supported: false`.
