"""JumpServer Community Edition REST API client + Wazuh health check."""

from __future__ import annotations

import logging

import httpx
from app.core.config import get_settings

logger = logging.getLogger(__name__)


class JumpServerClient:
    """Real JumpServer CE v4.10.22 API client using PrivateToken auth & DEFAULT org scope."""

    DEFAULT_ORG_ID = "00000000-0000-0000-0000-000000000002"

    def __init__(self) -> None:
        settings = get_settings()
        self.base_url = settings.jumpserver_url.rstrip("/")
        self.token = settings.jumpserver_token

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Token {self.token}",
            "X-JMS-ORG": self.DEFAULT_ORG_ID,
            "Content-Type": "application/json",
        }

    def health_check(self) -> tuple[bool, str]:
        try:
            r = httpx.get(
                f"{self.base_url}/api/v1/users/profile/",
                headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
                timeout=3.0,
            )
            if r.status_code == 200:
                return True, f"JumpServer CE API active ({r.json().get('username', 'admin')})"
            return False, f"JumpServer HTTP {r.status_code}"
        except (httpx.HTTPError, ValueError) as exc:
            return False, f"JumpServer unreachable: {exc}"

    def _resolve_user_id(self, username: str) -> str | None:
        r = httpx.get(
            f"{self.base_url}/api/v1/users/users/",
            params={"username": username},
            headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
            timeout=5.0,
        )
        if r.status_code == 200 and r.json():
            return str(r.json()[0]["id"])
        return None

    def _resolve_asset_id(self, asset_hostname: str) -> str | None:
        short = asset_hostname.split(".")[0]
        for candidate in (asset_hostname, short):
            r = httpx.get(
                f"{self.base_url}/api/v1/assets/hosts/",
                params={"name": candidate},
                headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
                timeout=5.0,
            )
            if r.status_code == 200:
                for item in r.json():
                    if item.get("name") in (asset_hostname, short) or item.get("address") in (asset_hostname, short):
                        return str(item["id"])
        return None

    def sync_jit_authorization(
        self,
        *,
        username: str,
        asset_hostname: str,
        expires_iso: str,
    ) -> tuple[bool, str]:
        perm_name = f"jit-{username}-{asset_hostname}"
        try:
            uid = self._resolve_user_id(username)
            aid = self._resolve_asset_id(asset_hostname)
            if not uid or not aid:
                return False, f"JumpServer missing user({username}={uid}) or asset({asset_hostname}={aid})"
            existing = httpx.get(
                f"{self.base_url}/api/v1/perms/asset-permissions/",
                params={"name": perm_name},
                headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
                timeout=5.0,
            )
            payload = {
                "name": perm_name,
                "users": [uid],
                "assets": [aid],
                "accounts": ["jms-operator"],
                "protocols": ["ssh"],
                "actions": ["connect", "upload", "download", "copy", "paste"],
                "date_expired": expires_iso,
                "is_active": True,
                "comment": "PrivilegeGuard GLPI-approved JIT authorization",
            }
            if existing.status_code == 200 and existing.json():
                pid = existing.json()[0]["id"]
                r = httpx.patch(
                    f"{self.base_url}/api/v1/perms/asset-permissions/{pid}/",
                    headers=self._headers(),
                    json=payload,
                    timeout=5.0,
                )
            else:
                r = httpx.post(
                    f"{self.base_url}/api/v1/perms/asset-permissions/",
                    headers=self._headers(),
                    json=payload,
                    timeout=5.0,
                )
            if r.status_code in (200, 201):
                return True, f"JumpServer asset-permission synced ({r.json().get('id', perm_name)})"
            return False, f"JumpServer returned HTTP {r.status_code}: {r.text[:160]}"
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            return False, str(exc)

    def revoke_jit_authorization(self, username: str, asset_hostname: str) -> tuple[bool, str]:
        perm_name = f"jit-{username}-{asset_hostname}"
        killed_sessions = 0
        try:
            r = httpx.get(
                f"{self.base_url}/api/v1/perms/asset-permissions/",
                params={"name": perm_name},
                headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
                timeout=5.0,
            )
            if r.status_code == 200:
                for p in r.json():
                    if p.get("name") == perm_name:
                        httpx.delete(
                            f"{self.base_url}/api/v1/perms/asset-permissions/{p['id']}/",
                            headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
                            timeout=5.0,
                        )
            sess_r = httpx.get(
                f"{self.base_url}/api/v1/terminal/sessions/",
                params={"is_finished": "false"},
                headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
                timeout=5.0,
            )
            if sess_r.status_code == 200:
                active_ids = [
                    s["id"]
                    for s in sess_r.json()
                    if username in str(s.get("user", "")) and asset_hostname in str(s.get("asset", ""))
                ]
                if active_ids:
                    kr = httpx.post(
                        f"{self.base_url}/api/v1/terminal/tasks/kill-session/",
                        headers=self._headers(),
                        json=active_ids,
                        timeout=5.0,
                    )
                    if kr.status_code in (200, 201):
                        killed_sessions = len(active_ids)
            return True, f"revoked {perm_name} (killed_active_sessions={killed_sessions})"
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            return False, str(exc)

    def list_sessions(self, limit: int = 25) -> list[dict]:
        try:
            r = httpx.get(
                f"{self.base_url}/api/v1/terminal/sessions/",
                params={"limit": limit},
                headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
                timeout=5.0,
            )
            if r.status_code == 200:
                data = r.json()
                return data.get("results", data) if isinstance(data, dict) else list(data)
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("JumpServer list_sessions deferred: %s", exc)
        return []

    def get_session_replay(self, session_id: str) -> dict:
        r = httpx.get(
            f"{self.base_url}/api/v1/terminal/sessions/{session_id}/replay/",
            headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
            timeout=8.0,
        )
        return r.json() if r.status_code == 200 else {"error": f"HTTP {r.status_code}"}

    def update_asset_account_secret(self, asset_hostname: str, account_username: str, new_secret: str) -> tuple[bool, str]:
        try:
            aid = self._resolve_asset_id(asset_hostname)
            if not aid:
                return False, f"Asset {asset_hostname} not registered in JumpServer"
            ar = httpx.get(
                f"{self.base_url}/api/v1/accounts/accounts/",
                params={"asset": aid, "username": account_username},
                headers={"Authorization": f"Token {self.token}", "X-JMS-ORG": self.DEFAULT_ORG_ID},
                timeout=5.0,
            )
            if ar.status_code == 200:
                matches = [a for a in ar.json() if a.get("username") == account_username]
                if matches:
                    pr = httpx.patch(
                        f"{self.base_url}/api/v1/accounts/accounts/{matches[0]['id']}/",
                        headers=self._headers(),
                        json={"secret": new_secret},
                        timeout=5.0,
                    )
                    if pr.status_code in (200, 201):
                        return True, f"JumpServer account {matches[0]['id']} synced"
            return False, f"JumpServer account {account_username}@{asset_hostname} not found"
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            return False, str(exc)


class WazuhClient:
    def __init__(self) -> None:
        settings = get_settings()
        self.api_url = settings.wazuh_api_url.rstrip("/")
        self.user = settings.wazuh_api_user
        self.password = settings.wazuh_api_password

    def health_check(self) -> tuple[bool, str]:
        try:
            r = httpx.post(
                f"{self.api_url}/security/user/authenticate",
                auth=(self.user, self.password),
                verify=False,
                timeout=2.5,
            )
            if r.status_code == 200:
                return True, "Wazuh Manager API authenticated"
            return False, f"Wazuh returned HTTP {r.status_code}"
        except (httpx.HTTPError, ValueError) as exc:
            return False, f"Wazuh monitoring unavailable: {exc}"

    def query_indexer_alerts(self, size: int = 20) -> list[dict]:
        try:
            r = httpx.post(
                "https://127.0.0.1:9200/wazuh-alerts-*/_search",
                auth=("admin", self.password),
                json={"size": size, "sort": [{"timestamp": {"order": "desc"}}], "query": {"match_all": {}}},
                verify=False,
                timeout=4.0,
            )
            if r.status_code == 200:
                return [h.get("_source", {}) for h in r.json().get("hits", {}).get("hits", [])]
        except (httpx.HTTPError, ValueError) as exc:
            logger.debug("Wazuh indexer query deferred: %s", exc)
        return []
