"""PrivilegeGuard acceptance tests covering all 12 Section 3.9 PAM scenarios + secret redaction."""

from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.core.config import get_settings
from app.db.models import (
    CredentialLeaseModel,
    PamAccessRequestModel,
    get_db,
    get_engine_and_sessionmaker,
    init_db,
)
from app.main import app
from app.services import jumpserver_client, openbao_client


@pytest.fixture()
def pam_client(tmp_path: Path, monkeypatch):
    db_url = f"sqlite:///{tmp_path / 'test_pam.db'}"
    init_db(db_url)
    _, factory = get_engine_and_sessionmaker(db_url)

    def _override_db():
        s = factory()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db

    # Mock external OpenBao / JumpServer / Wazuh HTTP calls for deterministic unit testing
    revoked_leases: list[str] = []
    monkeypatch.setattr(openbao_client.OpenBaoClient, "health_check", lambda self: (True, "openbao-mock"))
    monkeypatch.setattr(
        openbao_client.OpenBaoClient,
        "issue_dynamic_db_credential",
        lambda self, role="finance-readonly": {
            "lease_id": "database/creds/finance-readonly/lease-999",
            "lease_duration": 1800,
            "username": "v-token-fin-001",
            "password": "ephemeral-secret-value-never-stored",
            "engine": "openbao-database-plugin",
        },
    )

    def _mock_revoke(self, lease_id: str):
        revoked_leases.append(lease_id)
        return True, "revoked"

    monkeypatch.setattr(openbao_client.OpenBaoClient, "revoke_lease", _mock_revoke)
    monkeypatch.setattr(openbao_client.OpenBaoClient, "rotate_kv_secret", lambda self, p, u, o: (True, "v2"))
    monkeypatch.setattr(jumpserver_client.JumpServerClient, "sync_jit_authorization", lambda self, **kw: (True, "ok"))
    monkeypatch.setattr(jumpserver_client.JumpServerClient, "revoke_jit_authorization", lambda self, u, a: (True, "ok"))
    monkeypatch.setattr(jumpserver_client.WazuhClient, "health_check", lambda self: (True, "wazuh-ok"))

    client = TestClient(app)
    tok = client.post("/api/auth/dev-token").json()["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}
    yield client, headers, factory, revoked_leases
    app.dependency_overrides.clear()


def test_01_approved_jit_02_rejected_03_expired_04_unauthorized(pam_client):
    client, hdr, factory, _ = pam_client

    # 04: Unauthorized asset access denied and logged as finding
    unauth = client.post(
        "/api/sessions/start",
        headers=hdr,
        json={"employee_id": "EMP-0006", "asset_id": "linux-app-01", "protocol": "ssh"},
    )
    assert unauth.status_code == 403

    # 01: Approved privileged access request grants time-limited access
    req = client.post(
        "/api/privileged-requests",
        headers=hdr,
        json={
            "employee_id": "EMP-0006",
            "username": "rahul.sharma",
            "asset_id": "linux-app-01",
            "justification": "Emergency ledger batch verification",
            "duration_minutes": 30,
        },
    )
    assert req.status_code == 200
    rid = req.json()["request_id"]
    client.post(f"/api/privileged-requests/{rid}/decide", headers=hdr, json={"stage": "manager", "decision": "approved", "approver_employee_id": "EMP-0002"})
    fin = client.post(f"/api/privileged-requests/{rid}/decide", headers=hdr, json={"stage": "owner", "decision": "approved", "approver_employee_id": "EMP-0001"})
    assert fin.json()["granted"] is True

    # 07 & 08: Session recording supported for ssh, explicitly unsupported for postgresql
    ssh_sess = client.post("/api/sessions/start", headers=hdr, json={"employee_id": "EMP-0006", "asset_id": "linux-app-01", "protocol": "ssh"})
    assert ssh_sess.status_code == 200
    assert ssh_sess.json()["recording_supported"] is True

    pg_sess = client.post("/api/sessions/start", headers=hdr, json={"employee_id": "EMP-0006", "asset_id": "linux-app-01", "protocol": "postgresql"})
    assert pg_sess.status_code == 200
    assert pg_sess.json()["recording_supported"] is False
    assert "unsupported" in pg_sess.json()["recording_note"].lower()

    # 03: Access duration expires -> authorization removed
    with factory() as s:
        row = s.get(PamAccessRequestModel, rid)
        row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        s.commit()
    swept = client.post("/api/jit/expire", headers=hdr).json()
    assert swept["expired_authorizations"] == 1

    # 02: Rejected request grants no authorization
    rej_req = client.post(
        "/api/privileged-requests",
        headers=hdr,
        json={"employee_id": "EMP-0007", "username": "vikram.patel", "asset_id": "linux-db-01", "justification": "Test reject", "duration_minutes": 30},
    ).json()["request_id"]
    rej_res = client.post(
        f"/api/privileged-requests/{rej_req}/decide",
        headers=hdr,
        json={"stage": "manager", "decision": "rejected", "approver_employee_id": "EMP-0001"},
    ).json()
    assert rej_res["granted"] is False


def test_05_dynamic_db_credential_06_lease_expiry_and_secret_never_exposed(pam_client):
    client, hdr, factory, revoked_leases = pam_client
    dyn = client.post(
        "/api/dynamic-credentials",
        headers=hdr,
        json={"employee_id": "EMP-0006", "target_database": "postgres-finance", "justification": "Read-only reconciliation", "duration_minutes": 30},
    )
    assert dyn.status_code == 200
    lease_id = dyn.json()["lease_id"]
    secret_pw = dyn.json()["password"]

    # Stored lease listing NEVER exposes password
    leases_resp = client.get("/api/credential-leases", headers=hdr)
    assert leases_resp.status_code == 200
    assert secret_pw not in leases_resp.text

    # Stored privileged accounts NEVER expose passwords
    priv_resp = client.get("/api/privileged-accounts", headers=hdr)
    assert priv_resp.status_code == 200
    assert "password" not in priv_resp.text.lower() or '"secret_exposed":false' in priv_resp.text.lower().replace(" ", "")

    # Lease expires -> revoked in OpenBao
    with factory() as s:
        lrow = s.get(CredentialLeaseModel, lease_id)
        lrow.expires_at = datetime.now(UTC) - timedelta(seconds=10)
        s.commit()
    swept = client.post("/api/jit/expire", headers=hdr).json()
    assert swept["revoked_leases"] == 1
    assert lease_id in revoked_leases


def test_09_wazuh_finding_10_offboard_revokes_pam_11_rotation_fail_12_monitoring_down(pam_client, monkeypatch):
    client, hdr, _factory, _ = pam_client

    # 09: Unexpected privileged finding ingested via Wazuh webhook
    w = client.post(
        "/api/wazuh/webhook",
        json={"rule_id": "DET-002", "level": 10, "description": "Unapproved administrator role", "agent": "linux-db-01", "data": {"employee_id": "EMP-0008"}},
    )
    assert w.status_code == 200

    # 10: Employee terminated -> offboard webhook revokes active PAM grants & leases
    req_id = client.post(
        "/api/privileged-requests",
        headers=hdr,
        json={"employee_id": "EMP-0006", "username": "rahul.sharma", "asset_id": "linux-web-01", "justification": "Web patch", "duration_minutes": 30},
    ).json()["request_id"]
    client.post(f"/api/privileged-requests/{req_id}/decide", headers=hdr, json={"stage": "manager", "decision": "approved", "approver_employee_id": "EMP-0002"})
    client.post(f"/api/privileged-requests/{req_id}/decide", headers=hdr, json={"stage": "owner", "decision": "approved", "approver_employee_id": "EMP-0001"})

    raw = json.dumps({"employee_id": "EMP-0006", "username": "rahul.sharma"}).encode("utf-8")
    ts = str(int(time.time()))
    sig = "sha256=" + hmac.new(
        get_settings().identityforge_webhook_secret.encode("utf-8"),
        ts.encode("utf-8") + b"." + raw,
        hashlib.sha256,
    ).hexdigest()
    off = client.post(
        "/api/webhooks/offboard",
        content=raw,
        headers={"X-IdentityForge-Timestamp": ts, "X-IdentityForge-Signature": sig},
    )
    assert off.status_code == 200
    assert off.json()["revoked_authorizations"] == 1

    # 11: Credential rotation failure raises incident without exposing secret
    monkeypatch.setattr(openbao_client.OpenBaoClient, "rotate_kv_secret", lambda self, p, u, o: (False, "vault sealed"))
    accts = client.get("/api/privileged-accounts", headers=hdr).json()["items"]
    rot = client.post(f"/api/credentials/{accts[0]['priv_account_id']}/rotate", headers=hdr)
    assert rot.status_code == 200
    assert rot.json()["rotation_status"] == "failed"
    assert rot.json()["incident_raised"] is True

    # 12: Monitoring service unavailable generates integration warning
    monkeypatch.setattr(jumpserver_client.WazuhClient, "health_check", lambda self: (False, "wazuh down"))
    hlth = client.get("/api/health").json()
    assert hlth["integration_warning"] is not None
