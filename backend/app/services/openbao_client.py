"""Real OpenBao API client for KV v2, dynamic PostgreSQL credentials, lease revocation, and secret rotation."""

from __future__ import annotations

import secrets
from typing import Any

import httpx
from app.core.config import get_settings


class OpenBaoUnavailableError(RuntimeError):
    """Raised when OpenBao vault server cannot fulfill a request."""


class OpenBaoClient:
    def __init__(self) -> None:
        settings = get_settings()
        self.addr = settings.openbao_addr.rstrip("/")
        self.token = settings.openbao_token

    def _headers(self) -> dict[str, str]:
        return {"X-Vault-Token": self.token}

    def health_check(self) -> tuple[bool, str]:
        try:
            r = httpx.get(f"{self.addr}/v1/sys/health", timeout=2.5)
            if r.status_code in (200, 429, 472, 473):
                return True, f"OpenBao active (HTTP {r.status_code})"
            return False, f"OpenBao status HTTP {r.status_code}"
        except (httpx.HTTPError, ValueError) as exc:
            return False, f"OpenBao unreachable: {exc}"

    def issue_dynamic_db_credential(self, role_name: str = "finance-readonly") -> dict[str, Any]:
        """Requests dynamic temporary PostgreSQL credentials from OpenBao Database Secrets Engine."""
        try:
            r = httpx.get(
                f"{self.addr}/v1/database/creds/{role_name}",
                headers=self._headers(),
                timeout=5.0,
            )
            if r.status_code != 200:
                raise OpenBaoUnavailableError(f"OpenBao dynamic cred error HTTP {r.status_code}: {r.text}")
            body = r.json()
            return {
                "lease_id": body["lease_id"],
                "lease_duration": int(body["lease_duration"]),
                "username": body["data"]["username"],
                "password": body["data"]["password"],
                "engine": "openbao-database-plugin",
            }
        except OpenBaoUnavailableError:
            raise
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise OpenBaoUnavailableError(f"OpenBao connection failed: {exc}") from exc

    def revoke_lease(self, lease_id: str) -> tuple[bool, str]:
        try:
            r = httpx.put(
                f"{self.addr}/v1/sys/leases/revoke",
                headers=self._headers(),
                json={"lease_id": lease_id},
                timeout=4.0,
            )
            return r.status_code < 300, f"OpenBao lease revoke HTTP {r.status_code}"
        except (httpx.HTTPError, ValueError) as exc:
            return False, f"OpenBao revoke failed: {exc}"

    def rotate_kv_secret(self, kv_subpath: str, username: str, owner: str) -> tuple[bool, str]:
        """Rotates managed account password inside OpenBao KV v2 without returning the secret."""
        new_password = secrets.token_urlsafe(20)
        try:
            r = httpx.post(
                f"{self.addr}/v1/secret/data/{kv_subpath.lstrip('/')}",
                headers=self._headers(),
                json={"data": {"username": username, "password": new_password, "owner": owner}},
                timeout=4.0,
            )
            if r.status_code < 300:
                version = r.json().get("data", {}).get("version", "updated")
                return True, f"Rotated in OpenBao KV v2 (version={version})"
            return False, f"OpenBao KV write failed HTTP {r.status_code}"
        except (httpx.HTTPError, ValueError) as exc:
            return False, f"OpenBao rotation failed: {exc}"
