# Contributing to IdentityForge

Thank you for your interest in **IdentityForge** — an open-source enterprise IAM laboratory simulating Nexora Technologies.

## Development & Documentation Standards

1. **Zero Secret Material:** Never commit `.env` runtime configs, private TLS keys (`*.key`, `*.pem`), database dumps, or session recordings. Use `.env.example` placeholders only.
2. **Code Quality:**
   - Python backends follow `ruff` (`line-length = 120`) and strict `mypy` type checking.
   - Frontends use React, TypeScript (`tsc --noEmit`), and Tailwind CSS.
3. **Verification:** Run unit/acceptance tests (`pytest`) and frontend builds (`npm run build`) before opening a pull request.
4. **Honesty in Documentation:** Clearly label simulated/synthetic components (e.g., synthetic HR feed) vs native enterprise integrations (midPoint, Samba AD, Keycloak, OPA, GLPI, JumpServer CE, OpenBao, Wazuh).

## Submitting Pull Requests

1. Fork the repository and create a feature or documentation branch.
2. Ensure `ruff check` and `pytest` pass locally.
3. Describe the IAM workflow or documentation improvement clearly in your PR summary.
