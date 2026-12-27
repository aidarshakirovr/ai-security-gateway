"""Role-restricted audit, overview, and policy management endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from ai_security_gateway.audit.logger import PostgresAuditRecorder
from ai_security_gateway.auth.dependencies import (
    require_admin,
    require_auditor,
    require_authenticated_user,
)
from ai_security_gateway.auth.models import AuthenticatedUser
from ai_security_gateway.auth.oidc import build_authorization_url, generate_pkce_pair
from ai_security_gateway.errors import GatewayError
from ai_security_gateway.metrics.aggregates import (
    compute_overview_from_events,
    compute_overview_from_postgres,
)
from ai_security_gateway.policy.models import PolicyDocument

router = APIRouter()


class PolicyChangePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_version: str = Field(min_length=1, max_length=32)
    comment: str = Field(default="", max_length=256)
    policy: PolicyDocument


class PolicyRollbackPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base_version: str = Field(min_length=1, max_length=32)
    target_version: str = Field(min_length=1, max_length=32)
    comment: str = Field(min_length=3, max_length=256)


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise GatewayError(
            status_code=422,
            reason_code="INVALID_TIMESTAMP",
            message="Неверный формат даты/времени (требуется ISO-8601 UTC).",
        ) from exc


@router.get("/auth/oidc/config", tags=["auth"])
async def oidc_browser_config(request: Request) -> dict[str, str]:
    """Return OIDC Authorization Code + PKCE (S256) entry URL for browser login."""
    settings = request.app.state.settings
    _, challenge = generate_pkce_pair()
    auth_url = build_authorization_url(
        issuer=settings.keycloak_issuer,
        client_id=settings.keycloak_browser_client_id,
        redirect_uri="http://127.0.0.1:28000/auth/callback",
        state="example-state",
        code_challenge=challenge,
    )
    return {
        "flow": "authorization_code_pkce_s256",
        "issuer": settings.keycloak_issuer,
        "client_id": settings.keycloak_browser_client_id,
        "authorization_endpoint_example": auth_url,
    }


@router.get("/api/v1/overview", tags=["overview"])
async def get_overview_metrics(
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_authenticated_user)],
    period: Annotated[str, Query()] = "24h",
) -> dict[str, object]:
    engine = request.app.state.policy_engine
    if not (engine.can_read_audit(user.roles) or engine.can_manage_policies(user.roles)):
        raise GatewayError(
            status_code=403,
            reason_code="OVERVIEW_ACCESS_FORBIDDEN",
            message="Доступ к сводке разрешён только ролям auditor и admin.",
        )

    recorder = request.app.state.audit_recorder
    if isinstance(recorder, PostgresAuditRecorder):
        async with recorder.session_factory() as db_session:
            metrics = await compute_overview_from_postgres(db_session, period=period)
    else:
        events = await recorder.list_events(limit=50000)
        metrics = compute_overview_from_events(events, period=period)
    return metrics.to_dict()


@router.get("/api/v1/audit/events", tags=["audit"])
async def list_audit_events(
    request: Request,
    _user: Annotated[AuthenticatedUser, Depends(require_auditor)],
    request_id: Annotated[str | None, Query()] = None,
    stage: Annotated[str | None, Query()] = None,
    reason_code: Annotated[str | None, Query()] = None,
    decision: Annotated[str | None, Query()] = None,
    from_utc: Annotated[str | None, Query()] = None,
    to_utc: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
) -> dict[str, object]:
    recorder = request.app.state.audit_recorder
    events = await recorder.search_events(
        request_id=request_id,
        stage=stage,
        reason_code=reason_code,
        decision=decision,
        from_utc=_parse_iso_dt(from_utc),
        to_utc=_parse_iso_dt(to_utc),
        limit=limit,
    )
    return {
        "count": len(events),
        "events": [
            {
                "timestamp_utc": e.timestamp_utc.isoformat(),
                "request_id": e.request_id,
                "user_alias": e.user_alias,
                "model_alias": e.model_alias,
                "stage": e.stage,
                "decision": e.decision,
                "reason_code": e.reason_code,
                "policy_version": e.policy_version,
                "duration_ms": e.duration_ms,
                "secret_matches_count": e.secret_matches_count,
                "pii_masked_count": e.pii_masked_count,
            }
            for e in events
        ],
    }


@router.get("/api/v1/audit/trace/{request_id}", tags=["audit"])
async def get_audit_trace(
    request_id: str,
    request: Request,
    _user: Annotated[AuthenticatedUser, Depends(require_auditor)],
) -> dict[str, object]:
    recorder = request.app.state.audit_recorder
    events = await recorder.get_trace(request_id)
    return {
        "request_id": request_id,
        "steps": [
            {
                "timestamp_utc": e.timestamp_utc.isoformat(),
                "user_alias": e.user_alias,
                "model_alias": e.model_alias,
                "stage": e.stage,
                "decision": e.decision,
                "reason_code": e.reason_code,
                "policy_version": e.policy_version,
                "duration_ms": e.duration_ms,
                "secret_matches_count": e.secret_matches_count,
                "pii_masked_count": e.pii_masked_count,
            }
            for e in events
        ],
    }


@router.get("/api/v1/policies/current", tags=["policies"])
async def get_current_policy(
    request: Request,
    _user: Annotated[AuthenticatedUser, Depends(require_admin)],
) -> dict[str, object]:
    engine = request.app.state.policy_engine
    return {
        "version": engine.version,
        "models": list(engine.document.models.keys()),
        "roles": list(engine.document.roles.keys()),
        "document": engine.document.model_dump(),
    }


@router.get("/api/v1/policies/versions", tags=["policies"])
async def list_policy_versions(
    request: Request,
    _user: Annotated[AuthenticatedUser, Depends(require_admin)],
) -> dict[str, object]:
    versions = await request.app.state.policy_manager.list_versions()
    return {
        "count": len(versions),
        "versions": [
            {
                "version": v.version,
                "base_version": v.base_version,
                "restored_from": v.restored_from,
                "author": v.author,
                "comment": v.comment,
                "diff": v.diff,
                "is_active": v.is_active,
                "created_at_utc": v.created_at_utc.isoformat(),
            }
            for v in versions
        ],
    }


@router.post("/api/v1/policies/draft", tags=["policies"])
async def save_policy_draft(
    payload: PolicyChangePayload,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_admin)],
) -> dict[str, object]:
    draft, comparison = await request.app.state.policy_manager.save_draft(
        base_version=payload.base_version,
        candidate=payload.policy,
        author=user.alias,
        comment=payload.comment,
    )
    return {
        "draft_id": draft.draft_id,
        "base_version": draft.base_version,
        "author": draft.author,
        "updated_at_utc": draft.updated_at_utc.isoformat(),
        "comparison": comparison.to_dict(),
    }


@router.post("/api/v1/policies/publish", tags=["policies"])
async def publish_policy(
    payload: PolicyChangePayload,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_admin)],
) -> dict[str, object]:
    record = await request.app.state.policy_manager.publish(
        base_version=payload.base_version,
        candidate=payload.policy,
        author=user.alias,
        comment=payload.comment,
    )
    await request.app.state.audit_recorder.record(
        request_id=request.state.request_id,
        user_alias=user.alias,
        model_alias="policy",
        stage="policy_admin",
        decision="allow",
        reason_code="POLICY_PUBLISHED",
        policy_version=record.version,
        duration_ms=0,
    )
    return {
        "version": record.version,
        "base_version": record.base_version,
        "author": record.author,
        "comment": record.comment,
        "diff": record.diff,
        "is_active": record.is_active,
        "created_at_utc": record.created_at_utc.isoformat(),
    }


@router.post("/api/v1/policies/rollback", tags=["policies"])
async def rollback_policy(
    payload: PolicyRollbackPayload,
    request: Request,
    user: Annotated[AuthenticatedUser, Depends(require_admin)],
) -> dict[str, object]:
    record = await request.app.state.policy_manager.rollback(
        target_version=payload.target_version,
        base_version=payload.base_version,
        author=user.alias,
        comment=payload.comment,
    )
    await request.app.state.audit_recorder.record(
        request_id=request.state.request_id,
        user_alias=user.alias,
        model_alias="policy",
        stage="policy_admin",
        decision="allow",
        reason_code="POLICY_ROLLED_BACK",
        policy_version=record.version,
        duration_ms=0,
    )
    return {
        "version": record.version,
        "base_version": record.base_version,
        "restored_from": record.restored_from,
        "author": record.author,
        "comment": record.comment,
        "diff": record.diff,
        "is_active": record.is_active,
        "created_at_utc": record.created_at_utc.isoformat(),
    }
