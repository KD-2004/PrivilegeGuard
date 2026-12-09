"""PrivilegeGuard PAM orchestration, JIT approvals, OpenBao dynamic DB leases, and Wazuh detections."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
from app.core.config import get_settings
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger(__name__)
from app.db.models import (
    AssetModel,
    CredentialLeaseModel,
    PamAccessRequestModel,
    PamAuditEventModel,
    PamFindingModel,
    PamIncidentModel,
    PamSessionModel,
    PrivilegedAccountModel,
    get_db,
)
from app.services.jumpserver_client import JumpServerClient, WazuhClient
from app.services.openbao_client import OpenBaoClient, OpenBaoUnavailableError
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

router = APIRouter(prefix="/api", tags=["pam"])


class JitRequestCreate(BaseModel):
    employee_id: str
    username: str
    asset_id: str
    justification: str = Field(min_length=5)
    duration_minutes: int = Field(default=30, ge=5, le=480)


class JitDecision(BaseModel):
    stage: str = Field(pattern=r"^(manager|owner)$")
    decision: str = Field(pattern=r"^(approved|rejected)$")
    approver_employee_id: str


class DynamicDbRequest(BaseModel):
    employee_id: str
    target_database: str = Field(pattern=r"^(postgres-finance|postgres-hr)$")
    justification: str = Field(min_length=5)
    duration_minutes: int = Field(default=30, ge=15, le=120)
    approved_request_id: str | None = None


class SessionStartRequest(BaseModel):
    employee_id: str
    asset_id: str
    protocol: str = Field(default="ssh", pattern=r"^(ssh|postgresql|https)$")


class BreakGlassRequest(BaseModel):
    employee_id: str
    username: str
    asset_id: str
    incident_reference: str = Field(min_length=5)
    secondary_approver_id: str


def _require_pam_auth(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    try:
        return jwt.decode(
            token,
            get_settings().identityforge_jwt_secret,
            algorithms=["HS256"],
            options={"verify_aud": False},
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc


def _audit(
    db: Session,
    *,
    actor: str,
    action: str,
    target: str,
    outcome: str,
    metadata: dict[str, Any] | None = None,
) -> None:
    safe_meta = {
        k: ("[REDACTED]" if any(s in k.lower() for s in ("password", "secret", "token", "key")) else v)
        for k, v in (metadata or {}).items()
    }
    db.add(
        PamAuditEventModel(
            service="privilegeguard",
            correlation_id=str(uuid.uuid4()),
            actor=actor,
            action=action,
            target=target,
            outcome=outcome,
            metadata_json=safe_meta,
        )
    )


def _glpi_token(client: httpx.Client) -> str | None:
    s = get_settings()
    t = client.post(
        f"{s.glpi_url}/api.php/token",
        data={
            "grant_type": "password",
            "client_id": s.glpi_client_id,
            "client_secret": s.glpi_client_secret,
            "username": s.glpi_username,
            "password": s.glpi_password,
            "scope": "api user status",
        },
    )
    if t.status_code != 200:
        return None
    return t.json().get("access_token")


def _create_glpi_ticket(title: str, description: str, urgency: int = 3, ticket_type: int = 1) -> int | None:
    s = get_settings()
    try:
        with httpx.Client(timeout=4.0) as client:
            tok = _glpi_token(client)
            if not tok:
                return None
            r = client.post(
                f"{s.glpi_url}/api.php/Assistance/Ticket",
                headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json"},
                json={"name": title, "content": description, "urgency": urgency, "type": ticket_type},
            )
            if r.status_code in (200, 201):
                tid = r.json().get("id")
                if tid and ticket_type == 2:
                    client.post(
                        f"{s.glpi_url}/api.php/Assistance/Ticket/{tid}/Timeline/Validation",
                        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json", "Accept": "application/json"},
                        json={"comment_submission": description, "approver": {"id": 2}},
                    )
                return tid
    except (httpx.HTTPError, ValueError):
        return None
    return None


def _sync_glpi_ticket_approvals(db: Session) -> dict[str, Any]:
    """Reads GLPI Ticket Validation state and automatically syncs JumpServer JIT permissions."""
    s = get_settings()
    pending = db.query(PamAccessRequestModel).filter(PamAccessRequestModel.status == "pending", PamAccessRequestModel.glpi_ticket_id.isnot(None)).all()
    approved_count = 0
    rejected_count = 0
    if not pending:
        return {"checked": 0, "approved": 0, "rejected": 0}
    try:
        with httpx.Client(timeout=5.0) as client:
            tok = _glpi_token(client)
            if not tok:
                return {"checked": len(pending), "approved": 0, "rejected": 0}
            hdr = {"Authorization": f"Bearer {tok}", "Accept": "application/json"}
            for req in pending:
                vr = client.get(f"{s.glpi_url}/api.php/Assistance/Ticket/{req.glpi_ticket_id}/Timeline/Validation", headers=hdr)
                if vr.status_code != 200:
                    continue
                vals = vr.json() if isinstance(vr.json(), list) else vr.json().get("data", [])
                norm_vals = [v.get("item", v) if isinstance(v, dict) else {} for v in vals]
                if any(str(nv.get("status")) in ("4", "Refused", "refused") for nv in norm_vals):
                    req.status = "rejected"
                    rejected_count += 1
                elif any(str(nv.get("status")) in ("3", "Accepted", "accepted") for nv in norm_vals):
                    now = datetime.now(UTC)
                    req.manager_approved = True
                    req.owner_approved = True
                    req.status = "approved"
                    req.granted_at = now
                    req.expires_at = now + timedelta(minutes=req.duration_minutes)
                    JumpServerClient().sync_jit_authorization(
                        username=req.username,
                        asset_hostname=req.asset_id,
                        expires_iso=req.expires_at.isoformat(),
                    )
                    _audit(db, actor="glpi-validation-sync", action="pam.glpi_jit_granted", target=f"{req.employee_id}:{req.asset_id}", outcome="success")
                    approved_count += 1
        db.commit()
    except (httpx.HTTPError, ValueError, SQLAlchemyError) as exc:
        logger.warning("GLPI validation poll deferred: %s", exc)
    return {"checked": len(pending), "approved": approved_count, "rejected": rejected_count}


def ensure_assets_seeded(db: Session) -> None:
    seed_assets = [
        ("linux-web-01", "linux-web-01.corp.nexora.test", "linux_vm", "EMP-0001", "medium"),
        ("linux-app-01", "linux-app-01.corp.nexora.test", "linux_vm", "EMP-0001", "high"),
        ("linux-db-01", "linux-db-01.corp.nexora.test", "linux_vm", "EMP-0001", "critical"),
        ("linux-backup-01", "linux-backup-01.corp.nexora.test", "linux_vm", "EMP-0005", "critical"),
        ("postgres-finance", "postgres-finance.corp.nexora.test", "database", "EMP-0002", "critical"),
        ("postgres-hr", "postgres-hr.corp.nexora.test", "database", "EMP-0003", "critical"),
        ("automation-service", "automation-service.corp.nexora.test", "service_identity", "EMP-0001", "high"),
    ]
    for aid, host, atype, owner, sens in seed_assets:
        if not db.get(AssetModel, aid):
            db.add(AssetModel(asset_id=aid, hostname=host, asset_type=atype, owner_employee_id=owner, sensitivity=sens))
        acct_name = "jms-operator" if atype == "linux_vm" else ("bao_admin" if atype == "database" else "automation-service")
        if not db.query(PrivilegedAccountModel).filter(PrivilegedAccountModel.asset_id == aid).first():
            db.add(
                PrivilegedAccountModel(
                    asset_id=aid,
                    account_name=acct_name,
                    account_type="service" if atype == "service_identity" else "admin",
                    owner_employee_id=owner,
                    vault_path=f"secret/identityforge/assets/{aid}",
                    last_rotated_at=datetime.now(UTC) - timedelta(days=5),
                    rotation_status="healthy",
                    last_used_at=datetime.now(UTC) - timedelta(hours=12),
                )
            )
    db.commit()


@router.post("/auth/dev-token")
def issue_dev_token(username: str = "pam-admin", role: str = "it-sysadmin") -> dict[str, str]:
    now = int(time.time())
    tok = jwt.encode(
        {
            "sub": username,
            "preferred_username": username,
            "roles": [role],
            "iat": now,
            "exp": now + 1800,
        },
        get_settings().identityforge_jwt_secret,
        algorithm="HS256",
    )
    return {"access_token": tok, "token_type": "bearer"}


@router.get("/health")
def health(db: Session = Depends(get_db)) -> dict[str, Any]:
    ensure_assets_seeded(db)
    bao_ok, bao_msg = OpenBaoClient().health_check()
    jms_ok, jms_msg = JumpServerClient().health_check()
    wazuh_ok, wazuh_msg = WazuhClient().health_check()
    degraded_warning = None if wazuh_ok else "Monitoring integration unavailable; local audit queue active"
    return {
        "service": "privilegeguard",
        "status": "healthy" if bao_ok else "degraded",
        "integration_warning": degraded_warning,
        "dependencies": {
            "openbao": {"healthy": bao_ok, "detail": bao_msg},
            "jumpserver": {"healthy": jms_ok, "detail": jms_msg},
            "wazuh": {"healthy": wazuh_ok, "detail": wazuh_msg},
        },
    }


@router.get("/assets")
def list_assets(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    ensure_assets_seeded(db)
    assets = db.query(AssetModel).order_by(AssetModel.asset_id).all()
    return {
        "items": [
            {
                "asset_id": a.asset_id,
                "hostname": a.hostname,
                "asset_type": a.asset_type,
                "environment": a.environment,
                "owner_employee_id": a.owner_employee_id,
                "sensitivity": a.sensitivity,
                "status": a.status,
            }
            for a in assets
        ]
    }


@router.get("/privileged-accounts")
def list_privileged_accounts(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    """Lists privileged account metadata; NEVER exposes password or secret material."""
    ensure_assets_seeded(db)
    accounts = db.query(PrivilegedAccountModel).all()
    return {
        "items": [
            {
                "priv_account_id": str(a.priv_account_id),
                "asset_id": a.asset_id,
                "account_name": a.account_name,
                "account_type": a.account_type,
                "owner_employee_id": a.owner_employee_id,
                "vault_path": a.vault_path,
                "rotation_status": a.rotation_status,
                "last_rotated_at": a.last_rotated_at.isoformat() if a.last_rotated_at else None,
                "secret_exposed": False,
            }
            for a in accounts
        ]
    }


@router.post("/privileged-requests")
def request_jit_access(
    payload: JitRequestCreate,
    db: Session = Depends(get_db),
    _: dict = Depends(_require_pam_auth),
) -> dict[str, Any]:
    ensure_assets_seeded(db)
    asset = db.get(AssetModel, payload.asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Managed asset not found")

    glpi_id = _create_glpi_ticket(
        title=f"PAM JIT Request: {payload.username} -> {payload.asset_id} ({payload.duration_minutes}m)",
        description=payload.justification,
        urgency=3,
        ticket_type=2,
    )
    req = PamAccessRequestModel(
        employee_id=payload.employee_id,
        username=payload.username,
        asset_id=payload.asset_id,
        justification=payload.justification,
        duration_minutes=payload.duration_minutes,
        status="pending",
        glpi_ticket_id=glpi_id,
    )
    db.add(req)
    _audit(db, actor=payload.employee_id, action="pam.jit_requested", target=payload.asset_id, outcome="success")
    db.commit()
    return {"request_id": str(req.request_id), "status": req.status, "glpi_ticket_id": glpi_id}


@router.get("/privileged-requests")
def list_jit_requests(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    rows = db.query(PamAccessRequestModel).order_by(PamAccessRequestModel.created_at.desc()).limit(100).all()
    return {
        "items": [
            {
                "request_id": str(r.request_id),
                "employee_id": r.employee_id,
                "username": r.username,
                "asset_id": r.asset_id,
                "justification": r.justification,
                "duration_minutes": r.duration_minutes,
                "status": r.status,
                "manager_approved": r.manager_approved,
                "owner_approved": r.owner_approved,
                "is_break_glass": r.is_break_glass,
                "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            }
            for r in rows
        ]
    }


@router.post("/privileged-requests/{request_id}/decide")
def decide_jit_request(
    request_id: str,
    payload: JitDecision,
    db: Session = Depends(get_db),
    _: dict = Depends(_require_pam_auth),
) -> dict[str, Any]:
    req = db.get(PamAccessRequestModel, request_id)
    if not req:
        raise HTTPException(status_code=404, detail="PAM request not found")
    if payload.decision == "rejected":
        req.status = "rejected"
        _audit(db, actor=payload.approver_employee_id, action="pam.jit_rejected", target=req.asset_id, outcome="denied")
        db.commit()
        return {"request_id": request_id, "status": "rejected", "granted": False}

    if payload.stage == "manager":
        req.manager_approved = True
    else:
        req.owner_approved = True

    if req.manager_approved and req.owner_approved:
        now = datetime.now(UTC)
        req.status = "approved"
        req.granted_at = now
        req.expires_at = now + timedelta(minutes=req.duration_minutes)
        JumpServerClient().sync_jit_authorization(
            username=req.username,
            asset_hostname=req.asset_id,
            expires_iso=req.expires_at.isoformat(),
        )
        _audit(
            db,
            actor=payload.approver_employee_id,
            action="pam.jit_granted",
            target=f"{req.employee_id}:{req.asset_id}",
            outcome="success",
            metadata={"expires_at": req.expires_at.isoformat()},
        )
    db.commit()
    return {
        "request_id": request_id,
        "status": req.status,
        "granted": req.status == "approved",
        "expires_at": req.expires_at.isoformat() if req.expires_at else None,
    }


@router.post("/sessions/start")
def start_pam_session(
    payload: SessionStartRequest,
    db: Session = Depends(get_db),
    _: dict = Depends(_require_pam_auth),
) -> dict[str, Any]:
    now = datetime.now(UTC)
    authz = (
        db.query(PamAccessRequestModel)
        .filter(
            PamAccessRequestModel.employee_id == payload.employee_id,
            PamAccessRequestModel.asset_id == payload.asset_id,
            PamAccessRequestModel.status == "approved",
        )
        .first()
    )
    if not authz or (authz.expires_at and authz.expires_at.replace(tzinfo=UTC) <= now):
        db.add(
            PamFindingModel(
                rule_id="DET-003",
                severity="high",
                employee_id=payload.employee_id,
                asset_id=payload.asset_id,
                title=f"Unauthorized or expired privileged access attempt by {payload.employee_id}",
                detail=f"Attempted {payload.protocol} access to {payload.asset_id} without active JIT approval",
            )
        )
        _audit(db, actor=payload.employee_id, action="pam.session_denied", target=payload.asset_id, outcome="denied")
        db.commit()
        raise HTTPException(status_code=403, detail="No active approved JIT authorization for this asset")

    recording_supported = payload.protocol == "ssh"
    recording_note = (
        "SSH session video/asciicast recording enabled via JumpServer CE"
        if recording_supported
        else f"Session recording unsupported in JumpServer CE for protocol '{payload.protocol}'; auditing metadata & DB leases only"
    )
    sess = PamSessionModel(
        employee_id=payload.employee_id,
        asset_id=payload.asset_id,
        protocol=payload.protocol,
        recording_supported=recording_supported,
        recording_note=recording_note,
        status="active",
        expires_at=authz.expires_at or (now + timedelta(minutes=30)),
    )
    db.add(sess)
    _audit(
        db,
        actor=payload.employee_id,
        action="pam.session_started",
        target=payload.asset_id,
        outcome="success",
        metadata={"protocol": payload.protocol, "recording_supported": recording_supported},
    )
    db.commit()
    return {
        "session_id": str(sess.session_id),
        "asset_id": sess.asset_id,
        "protocol": sess.protocol,
        "recording_supported": recording_supported,
        "recording_note": recording_note,
        "status": "active",
    }


@router.post("/privileged-requests/sync-glpi")
def sync_glpi_approvals(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    return _sync_glpi_ticket_approvals(db)


@router.get("/sessions")
def list_sessions(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    rows = db.query(PamSessionModel).order_by(PamSessionModel.started_at.desc()).limit(100).all()
    items = [
        {
            "session_id": str(s.session_id),
            "employee_id": s.employee_id,
            "asset_id": s.asset_id,
            "protocol": s.protocol,
            "recording_supported": s.recording_supported,
            "recording_note": s.recording_note,
            "status": s.status,
            "started_at": s.started_at.isoformat(),
            "expires_at": s.expires_at.isoformat(),
            "source": "privilegeguard",
        }
        for s in rows
    ]
    for js in JumpServerClient().list_sessions(limit=25):
        items.append(
            {
                "session_id": str(js.get("id")),
                "employee_id": js.get("user"),
                "asset_id": js.get("asset"),
                "protocol": js.get("protocol", "ssh"),
                "recording_supported": bool(js.get("has_replay", True)),
                "recording_note": "JumpServer CE KoKo asciicast session recording",
                "status": "terminated" if js.get("is_finished") else "active",
                "started_at": js.get("date_start"),
                "expires_at": js.get("date_end"),
                "source": "jumpserver-ce",
            }
        )
    return {"items": items}


@router.get("/sessions/{session_id}/replay")
def get_session_replay(session_id: str, _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    return JumpServerClient().get_session_replay(session_id)


@router.post("/dynamic-credentials")
def request_dynamic_db_credential(
    payload: DynamicDbRequest,
    db: Session = Depends(get_db),
    _: dict = Depends(_require_pam_auth),
) -> dict[str, Any]:
    role_name = "finance-readonly" if payload.target_database == "postgres-finance" else "hr-readonly"
    bao = OpenBaoClient()
    try:
        cred = bao.issue_dynamic_db_credential(role_name)
    except OpenBaoUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    now = datetime.now(UTC)
    ttl_min = min(payload.duration_minutes, max(1, cred["lease_duration"] // 60))
    lease = CredentialLeaseModel(
        lease_id=cred["lease_id"],
        request_id=payload.approved_request_id,
        employee_id=payload.employee_id,
        target_database=payload.target_database,
        role_name=role_name,
        issued_username=cred["username"],
        status="active",
        expires_at=now + timedelta(minutes=ttl_min),
    )
    db.add(lease)
    _audit(
        db,
        actor=payload.employee_id,
        action="openbao.dynamic_db_issued",
        target=f"{payload.target_database}:{role_name}",
        outcome="success",
        metadata={"lease_id": cred["lease_id"], "issued_username": cred["username"]},
    )
    db.commit()
    return {
        "lease_id": lease.lease_id,
        "target_database": lease.target_database,
        "role_name": role_name,
        "username": cred["username"],
        "password": cred["password"],
        "expires_at": lease.expires_at.isoformat(),
        "note": "Ephemeral one-time credential; never stored in PrivilegeGuard database or shown again.",
    }


@router.get("/credential-leases")
def list_credential_leases(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    """Returns credential lease metadata only; NEVER exposes credentials."""
    rows = db.query(CredentialLeaseModel).order_by(CredentialLeaseModel.issued_at.desc()).limit(100).all()
    return {
        "items": [
            {
                "lease_id": l.lease_id,
                "employee_id": l.employee_id,
                "target_database": l.target_database,
                "role_name": l.role_name,
                "issued_username": l.issued_username,
                "status": l.status,
                "issued_at": l.issued_at.isoformat(),
                "expires_at": l.expires_at.isoformat(),
                "revoked_at": l.revoked_at.isoformat() if l.revoked_at else None,
            }
            for l in rows
        ]
    }


def _drop_ephemeral_pg_role(target_database: str, issued_username: str) -> None:
    try:
        import psycopg

        port = 5433 if target_database == "postgres-finance" else 5434
        db_name = "finance_db" if target_database == "postgres-finance" else "hr_db"
        pw = "NexoraFinanceDb2026!" if port == 5433 else "NexoraHrDb2026!"
        with psycopg.connect(host="127.0.0.1", port=port, user="bao_admin", password=pw, dbname=db_name, connect_timeout=3) as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = %s",
                    (issued_username,),
                )
                cur.execute(f'REASSIGN OWNED BY "{issued_username}" TO "bao_admin"')
                cur.execute(f'DROP OWNED BY "{issued_username}"')
                cur.execute(f'DROP ROLE IF EXISTS "{issued_username}"')
    except (psycopg.Error, OSError) as exc:
        logger.debug("Ephemeral PG role cleanup skipped for %s: %s", issued_username, exc)


@router.post("/credential-leases/{lease_id:path}/revoke")
def revoke_credential_lease(
    lease_id: str,
    db: Session = Depends(get_db),
    claims: dict = Depends(_require_pam_auth),
) -> dict[str, Any]:
    lease = db.get(CredentialLeaseModel, lease_id)
    if not lease:
        raise HTTPException(status_code=404, detail="Lease not found")
    bao_ok, detail = OpenBaoClient().revoke_lease(lease_id)
    _drop_ephemeral_pg_role(lease.target_database, lease.issued_username)
    lease.status = "revoked"
    lease.revoked_at = datetime.now(UTC)
    _audit(
        db,
        actor=claims.get("sub", "pam-admin"),
        action="openbao.lease_revoked",
        target=lease_id,
        outcome="success" if bao_ok else "warning",
        metadata={"detail": detail},
    )
    db.commit()
    return {"lease_id": lease_id, "status": "revoked", "openbao_revoked": bao_ok, "detail": detail}


@router.post("/leases/reconcile")
def reconcile_openbao_leases(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    """Verify every active DB lease against live OpenBao & clean orphaned PG roles after restarts."""
    s = get_settings()
    now = datetime.now(UTC)
    active_leases = db.query(CredentialLeaseModel).filter(CredentialLeaseModel.status == "active").all()
    reconciled: list[str] = []
    for lease in active_leases:
        alive = True
        expired = bool(lease.expires_at and lease.expires_at.replace(tzinfo=UTC) <= now)
        if expired:
            OpenBaoClient().revoke_lease(lease.lease_id)
            alive = False
        else:
            try:
                lr = httpx.post(
                    f"{s.openbao_addr.rstrip('/')}/v1/sys/leases/lookup",
                    headers={"X-Vault-Token": s.openbao_token},
                    json={"lease_id": lease.lease_id},
                    timeout=3.0,
                )
                if lr.status_code != 200:
                    alive = False
            except (httpx.HTTPError, ValueError):
                alive = True  # preserve active state if OpenBao itself is temporarily unreachable
        if not alive:
            lease.status = "revoked"
            lease.revoked_at = now
            reconciled.append(lease.lease_id)
            _drop_ephemeral_pg_role(lease.target_database, lease.issued_username)
            _audit(db, actor="lease-reconciler", action="openbao.lease_reconciled", target=lease.lease_id, outcome="revoked")
    db.commit()
    return {"checked": len(active_leases), "reconciled": len(reconciled), "lease_ids": reconciled}


@router.post("/jit/expire")
def expire_jit_and_leases(db: Session = Depends(get_db), claims: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    now = datetime.now(UTC)
    expired_reqs = (
        db.query(PamAccessRequestModel)
        .filter(PamAccessRequestModel.status == "approved", PamAccessRequestModel.expires_at <= now)
        .all()
    )
    for req in expired_reqs:
        req.status = "expired"
        req.revoked_at = now
        JumpServerClient().revoke_jit_authorization(req.username, req.asset_id)
        _audit(db, actor="jit-expiry-worker", action="pam.jit_expired", target=f"{req.employee_id}:{req.asset_id}", outcome="success")

    expired_sessions = (
        db.query(PamSessionModel)
        .filter(PamSessionModel.status == "active", PamSessionModel.expires_at <= now)
        .all()
    )
    for sess in expired_sessions:
        sess.status = "terminated"
        sess.ended_at = now

    expired_leases = (
        db.query(CredentialLeaseModel)
        .filter(CredentialLeaseModel.status == "active", CredentialLeaseModel.expires_at <= now)
        .all()
    )
    for lease in expired_leases:
        OpenBaoClient().revoke_lease(lease.lease_id)
        lease.status = "revoked"
        lease.revoked_at = now
        _audit(db, actor="jit-expiry-worker", action="openbao.lease_expired_revoked", target=lease.lease_id, outcome="success")

    db.commit()
    return {
        "expired_authorizations": len(expired_reqs),
        "terminated_sessions": len(expired_sessions),
        "revoked_leases": len(expired_leases),
    }


@router.post("/credentials/{priv_account_id}/rotate")
def rotate_privileged_credential(
    priv_account_id: str,
    db: Session = Depends(get_db),
    claims: dict = Depends(_require_pam_auth),
) -> dict[str, Any]:
    acct = db.get(PrivilegedAccountModel, priv_account_id)
    if not acct:
        raise HTTPException(status_code=404, detail="Privileged account not found")

    subpath = acct.vault_path.removeprefix("secret/")
    ok, detail = OpenBaoClient().rotate_kv_secret(subpath, acct.account_name, acct.owner_employee_id or "EMP-0001")
    if ok:
        # On live Linux assets, synchronize newly rotated OpenBao KV secret onto target SSH host & JumpServer account
        ssh_ports = {"linux-web-01": 2201, "linux-app-01": 2202, "linux-db-01": 2203, "linux-backup-01": 2204}
        if acct.asset_id in ssh_ports and detail != "v2":
            try:
                import paramiko
                s = get_settings()
                kv = httpx.get(
                    f"{s.openbao_addr.rstrip('/')}/v1/secret/data/{subpath}",
                    headers={"X-Vault-Token": s.openbao_token},
                    timeout=4.0,
                )
                if kv.status_code == 200:
                    data = kv.json().get("data", {}).get("data", {})
                    new_pw = data.get("password")
                    if new_pw:
                        JumpServerClient().update_asset_account_secret(acct.asset_id, acct.account_name, new_pw)
                        cli = paramiko.SSHClient()
                        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                        cli.connect("127.0.0.1", port=ssh_ports[acct.asset_id], username="nexora-ops", password="ChangeMeOpsAsset2026!", timeout=5.0, look_for_keys=False, allow_agent=False)
                        _, stdout, _stderr = cli.exec_command(
                            f"printf 'ChangeMeOpsAsset2026!\\n%s:%s\\n' '{acct.account_name}' '{new_pw}' | sudo -S -k chpasswd"
                        )
                        rc = stdout.channel.recv_exit_status()
                        cli.close()
                        if rc == 0:
                            detail = f"{detail}; live-linux-ssh-chpasswd+jumpserver-synced"
            except (httpx.HTTPError, paramiko.SSHException, OSError, ValueError) as exc:
                logger.warning("Linux SSH password sync skipped for %s: %s", acct.asset_id, exc)
        acct.last_rotated_at = datetime.now(UTC)
        acct.rotation_status = "healthy"
        _audit(db, actor=claims.get("sub", "pam-admin"), action="vault.secret_rotated", target=acct.asset_id, outcome="success", metadata={"detail": detail})
        db.commit()
        return {"priv_account_id": priv_account_id, "rotation_status": "healthy", "detail": detail}

    acct.rotation_status = "failed"
    glpi_id = _create_glpi_ticket(
        title=f"[DET-009] Credential rotation failed for {acct.asset_id}/{acct.account_name}",
        description="Automated credential rotation failed in OpenBao. Secret values intentionally omitted.",
        urgency=4,
    )
    db.add(
        PamFindingModel(
            rule_id="DET-009",
            severity="high",
            asset_id=acct.asset_id,
            title=f"Credential rotation failed for {acct.account_name} on {acct.asset_id}",
            detail="Rotation operation failed; secret material redacted.",
            glpi_incident_id=glpi_id,
        )
    )
    db.add(
        PamIncidentModel(
            source_system="privilegeguard",
            glpi_ticket_id=glpi_id,
            title=f"Credential rotation failure: {acct.asset_id}",
            severity="high",
            reference_id=str(acct.priv_account_id),
        )
    )
    _audit(db, actor=claims.get("sub", "pam-admin"), action="vault.secret_rotate", target=acct.asset_id, outcome="failed", metadata={"detail": detail})
    db.commit()
    return {"priv_account_id": priv_account_id, "rotation_status": "failed", "incident_raised": True, "glpi_ticket_id": glpi_id}


@router.post("/break-glass")
def trigger_break_glass(
    payload: BreakGlassRequest,
    db: Session = Depends(get_db),
    _: dict = Depends(_require_pam_auth),
) -> dict[str, Any]:
    now = datetime.now(UTC)
    expires = now + timedelta(minutes=60)
    req = PamAccessRequestModel(
        employee_id=payload.employee_id,
        username=payload.username,
        asset_id=payload.asset_id,
        justification=f"BREAK-GLASS EMERGENCY ({payload.incident_reference}), dual-acknowledged by {payload.secondary_approver_id}",
        duration_minutes=60,
        status="approved",
        manager_approved=True,
        owner_approved=True,
        is_break_glass=True,
        granted_at=now,
        expires_at=expires,
    )
    db.add(req)
    db.add(
        PamFindingModel(
            rule_id="PAM-BREAK-GLASS",
            severity="critical",
            employee_id=payload.employee_id,
            asset_id=payload.asset_id,
            title=f"Emergency break-glass access invoked by {payload.username}",
            detail=f"Incident={payload.incident_reference}, Secondary={payload.secondary_approver_id}",
        )
    )
    _audit(db, actor=payload.employee_id, action="pam.break_glass", target=payload.asset_id, outcome="warning", metadata={"incident": payload.incident_reference})
    db.commit()
    return {"request_id": str(req.request_id), "status": "approved", "expires_at": expires.isoformat()}


@router.post("/security/scan")
def run_security_scan(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    ensure_assets_seeded(db)
    now = datetime.now(UTC)
    new_findings: list[dict[str, Any]] = []

    # Check missing service account ownership (DET-006)
    for acct in db.query(PrivilegedAccountModel).filter(PrivilegedAccountModel.owner_employee_id.is_(None)).all():
        f = PamFindingModel(
            rule_id="DET-006",
            severity="medium",
            asset_id=acct.asset_id,
            title=f"Service account missing owner: {acct.account_name}",
            detail=f"Privileged account {acct.account_name} on {acct.asset_id} has no owner_employee_id",
        )
        db.add(f)
        new_findings.append({"rule_id": "DET-006", "title": f.title})

    # Check expired dynamic credentials awaiting revocation (DET-010)
    for lease in db.query(CredentialLeaseModel).filter(CredentialLeaseModel.status == "active", CredentialLeaseModel.expires_at <= now).all():
        f = PamFindingModel(
            rule_id="DET-010",
            severity="high",
            employee_id=lease.employee_id,
            asset_id=lease.target_database,
            title=f"Expired dynamic credential lease awaiting revocation: {lease.lease_id}",
            detail=f"Lease expired at {lease.expires_at.isoformat()} without revocation",
        )
        db.add(f)
        new_findings.append({"rule_id": "DET-010", "title": f.title})

    wazuh_ok, wazuh_msg = WazuhClient().health_check()
    db.commit()
    return {
        "new_findings": new_findings,
        "total_open_findings": db.query(PamFindingModel).filter(PamFindingModel.status == "open").count(),
        "wazuh_available": wazuh_ok,
        "monitoring_status": wazuh_msg,
    }


@router.get("/security/findings")
def list_findings(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    rows = db.query(PamFindingModel).order_by(PamFindingModel.detected_at.desc()).limit(100).all()
    return {
        "items": [
            {
                "finding_id": str(f.finding_id),
                "rule_id": f.rule_id,
                "source_system": f.source_system,
                "severity": f.severity,
                "employee_id": f.employee_id,
                "asset_id": f.asset_id,
                "title": f.title,
                "detail": f.detail,
                "status": f.status,
                "glpi_incident_id": f.glpi_incident_id,
                "detected_at": f.detected_at.isoformat(),
            }
            for f in rows
        ]
    }


@router.get("/wazuh/alerts")
def list_wazuh_alerts(_: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    return {"items": WazuhClient().query_indexer_alerts(size=25)}


@router.post("/wazuh/webhook")
def ingest_wazuh_webhook(payload: dict[str, Any], db: Session = Depends(get_db)) -> dict[str, Any]:
    lvl = int(payload.get("level", 5))
    sev = "critical" if lvl >= 12 else ("high" if lvl >= 8 else "medium")
    title = str(payload.get("description", "Wazuh PAM Security Alert"))
    glpi_id = _create_glpi_ticket(
        title=f"[WAZUH-{payload.get('rule_id', 'ALERT')}] {title}",
        description=f"Agent: {payload.get('agent')} | Level: {lvl} | Detail: {json.dumps(payload.get('data', {}))}",
        urgency=5 if lvl >= 12 else 4,
        ticket_type=1,
    ) if lvl >= 8 else None
    finding = PamFindingModel(
        rule_id=str(payload.get("rule_id", "WAZUH-ALERT")),
        source_system="wazuh",
        severity=sev,
        employee_id=payload.get("data", {}).get("employee_id"),
        asset_id=payload.get("agent"),
        title=title,
        detail=json.dumps(payload.get("data", {})),
        glpi_incident_id=glpi_id,
    )
    db.add(finding)
    if glpi_id:
        db.add(
            PamIncidentModel(
                source_system="wazuh",
                glpi_ticket_id=glpi_id,
                title=title,
                severity=sev,
                reference_id=str(payload.get("rule_id", "WAZUH-ALERT")),
            )
        )
    db.commit()
    return {"finding_id": str(finding.finding_id), "status": "ingested", "glpi_incident_id": glpi_id}


@router.post("/webhooks/offboard")
async def offboard_pam_webhook(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    raw_body = await request.body()
    ts = request.headers.get("X-IdentityForge-Timestamp")
    sig = request.headers.get("X-IdentityForge-Signature")
    if not ts or not sig:
        raise HTTPException(status_code=401, detail="Missing webhook signature headers")
    expected = "sha256=" + hmac.new(
        get_settings().identityforge_webhook_secret.encode("utf-8"),
        ts.encode("utf-8") + b"." + raw_body,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise HTTPException(status_code=401, detail="Invalid webhook HMAC signature")

    data = json.loads(raw_body.decode("utf-8"))
    employee_id = data["employee_id"]
    now = datetime.now(UTC)

    revoked_reqs = 0
    for req in db.query(PamAccessRequestModel).filter(PamAccessRequestModel.employee_id == employee_id, PamAccessRequestModel.status == "approved").all():
        req.status = "revoked"
        req.revoked_at = now
        JumpServerClient().revoke_jit_authorization(req.username, req.asset_id)
        revoked_reqs += 1

    revoked_leases = 0
    for lease in db.query(CredentialLeaseModel).filter(CredentialLeaseModel.employee_id == employee_id, CredentialLeaseModel.status == "active").all():
        OpenBaoClient().revoke_lease(lease.lease_id)
        lease.status = "revoked"
        lease.revoked_at = now
        revoked_leases += 1

    terminated_sessions = 0
    for sess in db.query(PamSessionModel).filter(PamSessionModel.employee_id == employee_id, PamSessionModel.status == "active").all():
        sess.status = "terminated"
        sess.ended_at = now
        terminated_sessions += 1

    _audit(
        db,
        actor="identity360-leaver-webhook",
        action="pam.employee_offboard_revoked",
        target=employee_id,
        outcome="success",
        metadata={"requests": revoked_reqs, "leases": revoked_leases, "sessions": terminated_sessions},
    )
    db.commit()
    return {
        "employee_id": employee_id,
        "revoked_authorizations": revoked_reqs,
        "revoked_leases": revoked_leases,
        "terminated_sessions": terminated_sessions,
    }


@router.get("/dashboard/metrics")
def pam_dashboard_metrics(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    ensure_assets_seeded(db)
    return {
        "managed_assets": db.query(AssetModel).count(),
        "privileged_identities": db.query(PrivilegedAccountModel).count(),
        "active_sessions": db.query(PamSessionModel).filter(PamSessionModel.status == "active").count(),
        "dynamic_credentials": db.query(CredentialLeaseModel).filter(CredentialLeaseModel.status == "active").count(),
        "pending_approvals": db.query(PamAccessRequestModel).filter(PamAccessRequestModel.status == "pending").count(),
        "security_findings": db.query(PamFindingModel).filter(PamFindingModel.status == "open").count(),
    }


@router.get("/audit-events")
def list_pam_audits(db: Session = Depends(get_db), _: dict = Depends(_require_pam_auth)) -> dict[str, Any]:
    rows = db.query(PamAuditEventModel).order_by(PamAuditEventModel.occurred_at.desc()).limit(150).all()
    return {
        "items": [
            {
                "event_id": str(r.event_id),
                "actor": r.actor,
                "action": r.action,
                "target": r.target,
                "outcome": r.outcome,
                "metadata": r.metadata_json,
                "occurred_at": r.occurred_at.isoformat(),
            }
            for r in rows
        ]
    }
