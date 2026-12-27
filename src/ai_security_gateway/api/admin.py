"""Protected administrative and audit endpoints enforcing strict RBAC."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from ai_security_gateway.auth.dependencies import require_admin, require_auditor
from ai_security_gateway.auth.models import AuthenticatedUser
from ai_security_gateway.auth.oidc import build_authorization_url, generate_pkce_pair

router = APIRouter()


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


@router.get("/api/v1/audit/events", tags=["audit"])
async def list_audit_events(
    request: Request,
    _user: Annotated[AuthenticatedUser, Depends(require_auditor)],
) -> dict[str, object]:
    recorder = request.app.state.audit_recorder
    events = await recorder.list_events(limit=200)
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
    }
