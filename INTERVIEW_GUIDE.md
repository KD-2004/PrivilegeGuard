# PrivilegeGuard — PAM Technical Interview Guide

## Key Interview Topics & Answers

### 1. How do OpenBao Dynamic Database Credentials work?
- Instead of handing an analyst a static DB password, OpenBao (`database` secrets engine) dynamically executes `CREATE ROLE "v-token-..." WITH LOGIN PASSWORD '...' VALID UNTIL ...` inside `finance_db` / `hr_db`.
- When the 30-minute lease expires or an employee is terminated, OpenBao revokes the role (`DROP ROLE`), and PrivilegeGuard terminates active DB sessions cleanly.

### 2. How do you handle JumpServer Community Edition limitations?
- JumpServer CE does not include enterprise ITSM workflows, external vault sync, or PostgreSQL TCP video proxy recording.
- PrivilegeGuard bridges GLPI validations and OpenBao externally via REST, records SSH sessions natively through KoKo (`:2222`), and honestly flags DB TCP video recording as unsupported (`recording_supported: false`) while pairing SQL/lease metadata audits.

### 3. How does Wazuh alerting integrate with ITSM?
- Events written to OpenBao/IdentityForge JSON logs trigger Wazuh Rule `100101` (`level 12`), index into `wazuh-alerts-*`, and invoke `custom-glpi-webhook.py` -> GLPI Incident creation automatically.
