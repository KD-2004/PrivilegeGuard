<p align="center">
  <img src="./docs/assets/banners/privilegeguard-banner.png" alt="PrivilegeGuard PAM Banner" width="100%" />
</p>

<p align="center">
  <img src="./docs/assets/logos/privilegeguard-logo.png" alt="PrivilegeGuard Logo" width="90" />
</p>

<h1 align="center">PrivilegeGuard — Privileged Access Management &amp; Identity Security</h1>

<p align="center">
  <strong>JumpServer CE · OpenBao Dynamic PostgreSQL Credentials · Live SSH Rotation · Wazuh SIEM · GLPI JIT</strong>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-0EA5E9.svg" alt="License: Apache 2.0"></a>
  <img src="https://img.shields.io/badge/Release-v1.0.0-F59E0B.svg" alt="Release v1.0.0">
  <img src="https://img.shields.io/badge/JumpServer%20CE-v4.10.22-0284C7.svg" alt="JumpServer CE v4.10.22">
  <img src="https://img.shields.io/badge/OpenBao-2.1.0-14B8A6.svg" alt="OpenBao 2.1.0">
  <img src="https://img.shields.io/badge/Wazuh-4.10.5-1D4ED8.svg" alt="Wazuh 4.10.5">
</p>

<p align="center">
  <a href="https://github.com/KD-2004/IdentityForge">IdentityForge Master</a> ·
  <a href="https://github.com/KD-2004/Identity360">Identity360</a> ·
  <a href="https://github.com/KD-2004/ZeroTrust-IAM">ZeroTrust IAM</a> ·
  <a href="https://github.com/KD-2004/PrivilegeGuard/releases/tag/v1.0.0">Release v1.0.0 &amp; Demo Video</a>
</p>

---

<p align="center">
  <img src="./docs/screenshots/01-pam-overview.png" alt="PrivilegeGuard PAM Overview showing 7 managed assets and redacted vaulted accounts" width="100%" />
</p>

---

## Executive Overview

**PrivilegeGuard** is the Privileged Access Management (PAM) and Identity Security pillar of [IdentityForge](https://github.com/KD-2004/IdentityForge). It replaces permanent standing administrator access and shared database passwords with dual-approved Just-in-Time (JIT) SSH grants, ephemeral database credentials, live password rotation, session recording, and SIEM incident escalation.

- **Enterprise Concepts Demonstrated:** Implements workflows analogous to commercial PAM platforms (**CyberArk**, **BeyondTrust**, **Delinea**) using **JumpServer Community Edition `v4.10.22`**, **OpenBao `2.1.0`**, **Wazuh `4.10.5`**, and **GLPI `11.0.14`** — without claiming commercial product integration.

---

## Live Demonstration Video

<p align="center">
  <a href="https://github.com/KD-2004/PrivilegeGuard/releases/download/v1.0.0/privilegeguard-pam-demo.mp4">
    <img src="./docs/assets/thumbnails/privilegeguard-demo-thumb.png" alt="Play PrivilegeGuard PAM Demo Video" width="80%" />
  </a>
</p>
<p align="center">
  <a href="https://github.com/KD-2004/PrivilegeGuard/releases/download/v1.0.0/privilegeguard-pam-demo.mp4">
    <img src="./docs/assets/thumbnails/privilegeguard-preview.gif" alt="PrivilegeGuard Preview" width="68%" />
  </a>
</p>

- **Full PrivilegeGuard PAM Walkthrough MP4 (`privilegeguard-pam-demo.mp4` — `4m 14s`, `12.68 MB`, narrated `1920×1080`):** [**Play / Download from Release `v1.0.0`**](https://github.com/KD-2004/PrivilegeGuard/releases/download/v1.0.0/privilegeguard-pam-demo.mp4)
- **Recruiter Highlight MP4 (`privilegeguard-highlight.mp4` — `54.0s`, `2.90 MB`, narrated):** [**Play / Download from Release `v1.0.0`**](https://github.com/KD-2004/PrivilegeGuard/releases/download/v1.0.0/privilegeguard-highlight.mp4)
- **Complete Ecosystem Video Gallery (All 4 Projects):** [**Watch on Master Repository (`KD-2004/IdentityForge`)**](https://github.com/KD-2004/IdentityForge#live-demonstration-videos)

---

## Complete Module Matrix (`P01`–`P25`)

| ID | Module | Verification Status | Implementation & Integrated Product |
| --- | --- | --- | --- |
| `P01` | Asset inventory | Implemented and live verified | 4 Ubuntu SSH servers (`linux-web/app/db/backup-01`), 2 PG DBs, `automation-service` |
| `P02` | Privileged account inventory | Implemented and live verified | All 7 accounts seeded with strict UI/API secret redaction |
| `P03` | Credential vault | Implemented and live verified | Live OpenBao `2.1.0` KV v2 store (`(Secrets Redacted)` in UI) |
| `P04` | Secrets policies | Implemented and live verified | OpenBao HCL policies + audit file device |
| `P05` | Password rotation | Implemented and live verified | OpenBao KV v2 rotation + live Linux `sudo chpasswd` + JumpServer sync |
| `P06` | Dynamic credentials | Implemented and live verified | OpenBao `database/creds/{finance,hr}-readonly` generating `v-token-*` PG roles |
| `P07` | Credential expiration | Implemented and live verified | Immediate OpenBao revoke + 60s `reconcile_openbao_leases` (`DROP ROLE`) |
| `P08` | Privileged access requests | Implemented and live verified | `POST /api/privileged-requests` creating GLPI Type-2 tickets + validations |
| `P09` | Approval workflow | Implemented and live verified | GLPI `Timeline/Validation` polling + manager & asset owner dual approval |
| `P10` | Just-in-Time access | Implemented and live verified | Automated JumpServer `asset-permissions` sync with `date_expired` |
| `P11` | Automatic revocation | Implemented and live verified | 60s expiry sweep killing active KoKo SSH sessions & deleting permissions |
| `P12` | Session management | Implemented and live verified | Live KoKo SSH bastion (`:2222`) brokering sessions as `jms-operator` |
| `P13` | Session recording | **Live verified (SSH)** / **Unsupported in free edition (PG TCP)** | KoKo SSH produces downloadable asciicast replays (`200`). PostgreSQL TCP video recording is CE-unsupported (`recording_supported: false` + SQL/lease audit) |
| `P14` | Session auditing | Implemented and live verified | Merged local + JumpServer `/api/v1/terminal/sessions/` feed & replay API |
| `P15` | Least privilege | Implemented and live verified | Dynamic PG role `SELECT 1` succeeds; `CREATE TABLE` denied |
| `P16` | Service account management | Implemented and live verified | `automation-service` ownership (`EMP-0001`), vault path & rotation health |
| `P17` | Emergency access | Implemented and live verified | Break-glass request workflow + high-severity finding |
| `P18` | Privileged access review | Implemented and live verified | Periodic PAM entitlement review & policy scan (`POST /api/security/scan`) |
| `P19` | Dormant account detection | Implemented and live verified | Stale rotation/unused credential detection rules |
| `P20` | Excessive privilege detection | Implemented and live verified | Unauthorized/expired privilege findings |
| `P21` | Authentication monitoring | Implemented and live verified | Wazuh Indexer polling + JumpServer login metrics |
| `P22` | Security alerting | Implemented and live verified | Wazuh `4.10.5` Manager JSON Rule `100101` (`level 12`) indexed live |
| `P23` | Incident management | Implemented and live verified | Wazuh `custom-glpi` webhook creating real GLPI Incident tickets |
| `P24` | Compliance reporting | Implemented and live verified | `privileged-access.json` & `credential-rotation.json` (`secret_exposed: false`) |
| `P25` | Backup and recovery | Implemented and live verified | Isolated temp `finance_db` / `hr_db` restores (`100%` row parity) |

---

## Architecture & Native Consoles

```mermaid
flowchart LR
    ENG["Engineer / Analyst"] -->|1. JIT or DB Request| API["PrivilegeGuard API (:8003) + 60s Scheduler"]
    API -->|2. HLAPI Ticket + Validation| GLPI["GLPI 11 (:8082)"]
    MGR["Manager & Owner"] -->|3. Dual Approval| API
    API -->|4a. Sync Asset Perm + Secret| JMS["JumpServer CE v4.10.22 (:8083 / KoKo :2222)"]
    API -->|4b. Dynamic Lease / KV v2 Rotate| BAO["OpenBao 2.1.0 (:8200)"]
    BAO -->|5. Ephemeral v-token-* Role| PGDB["postgres-finance / postgres-hr"]
    ENG -->|6. Recorded KoKo SSH| JMS --> LINUX["4 Ubuntu SSH Assets (:2201-:2204)"]
    WAZ["Wazuh 4.10.5 (Rules 100100-100120)"] -->|7. Rule 100101 Alert| API --> GLPI
```

| JumpServer CE Console | Wazuh 4.10.5 Overview | PrivilegeGuard Dynamic Leases |
| --- | --- | --- |
| ![JumpServer CE](./docs/screenshots/native-jumpserver-console.png) | ![Wazuh Dashboard](./docs/screenshots/native-wazuh-dashboard.png) | ![Dynamic Leases](./docs/screenshots/03-pam-dynamic-leases.png) |

---

## Installation, Testing & Known Limitations

- **Setup:** Deploy `--profile core --profile privilegeguard --profile assets --profile monitoring` from [IdentityForge](https://github.com/KD-2004/IdentityForge), run `docker exec if-openbao sh /openbao/bootstrap-openbao.sh`, start `uvicorn app.main:app --app-dir privilegeguard/backend --port 8003` and `npm --prefix privilegeguard/frontend run dev -- --port 3003`.
- **Tests:** `pytest -v` (`3/3` acceptance tests in isolated SQLite), `ruff` (`0` errors), `mypy` (`0` issues across 11 files), plus full live `verify_step3_live_pam.py` (GLPI Ticket `151`, live KoKo SSH kill/replay, live `sudo chpasswd` rotation, OpenBao PG restart reconcile, Wazuh Rule `100101` -> GLPI incidents).
- **Security & Limitations:** PostgreSQL TCP video recording is **unsupported by JumpServer CE** (`recording_supported: false` + SQL/lease audit). Upstream `jumpserver/jms_all:v4.10.22` (25 Critical, 531 High) and `wazuh/*:4.10.5` images carry upstream CVEs in Trivy scans — deploy strictly in isolated local networks.
- **Guides:** [`PORTFOLIO_CASE_STUDY.md`](./PORTFOLIO_CASE_STUDY.md) · [`INTERVIEW_GUIDE.md`](./INTERVIEW_GUIDE.md) · [`docs/jumpserver-ce-limitations.md`](./docs/jumpserver-ce-limitations.md)

---

## Author

**Kaushal Dholakiya** · M.Sc. Cyber Security — Manipal University Jaipur · [github.com/KD-2004](https://github.com/KD-2004)
