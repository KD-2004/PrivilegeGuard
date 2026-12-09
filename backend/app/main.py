"""PrivilegeGuard FastAPI application entrypoint."""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager

from app.api.routes import _sync_glpi_ticket_approvals, expire_jit_and_leases, reconcile_openbao_leases, router
from app.db.models import get_engine_and_sessionmaker, init_db
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

logger = logging.getLogger("privilegeguard.scheduler")


def _run_pam_scheduled_cycle() -> None:
    _, factory = get_engine_and_sessionmaker()
    with factory() as db:
        reconcile_openbao_leases(db=db, _={})
        expire_jit_and_leases(db=db, claims={"sub": "pam-scheduler"})
        _sync_glpi_ticket_approvals(db=db)


async def _pam_scheduler_loop() -> None:
    await asyncio.sleep(3)
    while True:
        try:
            await asyncio.to_thread(_run_pam_scheduled_cycle)
        except Exception as exc:  # noqa: BLE001 — background scheduler boundary keeps loop alive
            logger.warning("PAM scheduler cycle error: %s", exc)
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    task = None
    if not os.getenv("PYTEST_CURRENT_TEST"):
        task = asyncio.create_task(_pam_scheduler_loop())
    try:
        yield
    finally:
        if task:
            task.cancel()


app = FastAPI(title="PrivilegeGuard — Enterprise PAM & Secrets API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:3003",
        "https://pam.nexora.test",
        "https://identityforge.nexora.test",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
