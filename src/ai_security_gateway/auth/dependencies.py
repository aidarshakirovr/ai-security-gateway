"""FastAPI authentication and RBAC dependencies."""

from __future__ import annotations

from fastapi import Request

from ai_security_gateway.auth.jwks import JWKSVerifier, TokenValidationError
from ai_security_gateway.auth.models import AuthenticatedUser
from ai_security_gateway.errors import GatewayError


def _extract_bearer_token(request: Request) -> str:
    auth_header = request.headers.get("Authorization")
    if not auth_header:
        raise TokenValidationError("AUTH_REQUIRED")
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise TokenValidationError("AUTH_MALFORMED_HEADER")
    return parts[1].strip()


async def require_authenticated_user(request: Request) -> AuthenticatedUser:
    """Verify JWT access token via JWKS. Ignores any client-supplied role headers or body."""
    verifier: JWKSVerifier | None = getattr(request.app.state, "jwks_client", None)
    if verifier is None:
        raise GatewayError(
            status_code=503,
            reason_code="AUTH_NOT_CONFIGURED",
            message="Проверка токенов не настроена.",
        )
    token = _extract_bearer_token(request)
    user = await verifier.verify_access_token(token)
    request.state.user = user
    return user


async def require_auditor(request: Request) -> AuthenticatedUser:
    user = await require_authenticated_user(request)
    policy_engine = request.app.state.policy_engine
    if not policy_engine.can_read_audit(user.roles):
        raise GatewayError(
            status_code=403,
            reason_code="AUDIT_ACCESS_FORBIDDEN",
            message="Доступ к журналу аудита разрешён только роли auditor.",
        )
    return user


async def require_admin(request: Request) -> AuthenticatedUser:
    user = await require_authenticated_user(request)
    policy_engine = request.app.state.policy_engine
    if not policy_engine.can_manage_policies(user.roles):
        raise GatewayError(
            status_code=403,
            reason_code="POLICY_ACCESS_FORBIDDEN",
            message="Управление политиками разрешено только роли admin.",
        )
    return user
