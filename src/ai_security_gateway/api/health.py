"""Liveness and readiness endpoints returning safe dependency status without connection details."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter(tags=["health"])


@router.get("/health/live")
async def health_live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/health/ready")
async def health_ready(request: Request) -> JSONResponse:
    checks: dict[str, str] = {}
    all_ok = True

    # 1. Policy engine check
    policy_engine = getattr(request.app.state, "policy_engine", None)
    if policy_engine is not None and policy_engine.is_loaded:
        checks["policy"] = "ok"
    else:
        checks["policy"] = "unavailable"
        all_ok = False

    # 2. Database check (if configured)
    db_check = getattr(request.app.state, "db_health_check", None)
    if db_check is not None:
        try:
            db_ok = await db_check()
        except Exception:
            db_ok = False
        checks["database"] = "ok" if db_ok else "unavailable"
        if not db_ok:
            all_ok = False

    # 3. JWKS / Auth check (if configured)
    jwks_client = getattr(request.app.state, "jwks_client", None)
    if jwks_client is not None:
        try:
            jwks_ok = await jwks_client.health_check()
        except Exception:
            jwks_ok = False
        checks["auth_jwks"] = "ok" if jwks_ok else "unavailable"
        if not jwks_ok:
            all_ok = False

    # 4. Model adapter check
    adapter = getattr(request.app.state, "adapter", None)
    if adapter is not None:
        try:
            model_ok = await adapter.health_check()
        except Exception:
            model_ok = False
        checks["model_backend"] = "ok" if model_ok else "unavailable"
        if not model_ok:
            all_ok = False
    else:
        checks["model_backend"] = "unavailable"
        all_ok = False

    status_code = 200 if all_ok else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "status": "ready" if all_ok else "not_ready",
            "dependencies": checks,
        },
    )
