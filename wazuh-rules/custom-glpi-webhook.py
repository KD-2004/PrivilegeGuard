#!/usr/bin/env python3
"""Wazuh Integrator script forwarding high-severity PAM alerts to PrivilegeGuard & GLPI."""

from __future__ import annotations

import json
import os
import sys
import urllib.request


def main() -> int:
    if len(sys.argv) < 2:
        return 1
    alert_file = sys.argv[1]
    webhook_url = os.getenv("PRIVILEGEGUARD_ALERT_WEBHOOK", "http://host.docker.internal:8003/api/wazuh/webhook")
    with open(alert_file, encoding="utf-8") as fh:
        alert = json.load(fh)

    payload = {
        "rule_id": alert.get("rule", {}).get("id", "WAZUH-ALERT"),
        "level": alert.get("rule", {}).get("level", 5),
        "description": alert.get("rule", {}).get("description", "Wazuh security finding"),
        "agent": alert.get("agent", {}).get("name", "unknown"),
        "data": alert.get("data", {}),
    }
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return 0 if resp.status < 300 else 1


if __name__ == "__main__":
    raise SystemExit(main())
