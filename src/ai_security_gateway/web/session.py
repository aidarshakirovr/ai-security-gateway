"""Signed HttpOnly session cookies with CSRF protection and RBAC helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from fastapi import Request, Response

from ai_security_gateway.auth.models import AuthenticatedUser
from ai_security_gateway.errors import GatewayError

SESSION_COOKIE_NAME = "aisg_session"


@dataclass(frozen=True)
class WebSession:
    subject: str
    alias: str
    roles: frozenset[str]
    csrf_token: str
    exp: int

    def to_user(self) -> AuthenticatedUser:
        return AuthenticatedUser(
            subject=self.subject,
            alias=self.alias,
            roles=self.roles,
            tool_permissions=frozenset(),
        )


def _sign(payload_b64: str, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).hexdigest()


def encode_session(user: AuthenticatedUser, *, secret: str, ttl_seconds: int) -> tuple[str, str]:
    csrf_token = secrets.token_urlsafe(24)
    payload = {
        "sub": user.subject,
        "alias": user.alias,
        "roles": sorted(user.roles),
        "csrf": csrf_token,
        "exp": int(time.time()) + ttl_seconds,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii")
    sig = _sign(b64, secret)
    return f"{b64}.{sig}", csrf_token


def decode_session(cookie_value: str, *, secret: str) -> WebSession | None:
    if "." not in cookie_value:
        return None
    b64, sig = cookie_value.rsplit(".", 1)
    expected = _sign(b64, secret)
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        raw = base64.urlsafe_b64decode(b64.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    exp = int(data.get("exp", 0))
    if exp <= int(time.time()):
        return None
    roles = frozenset(str(r) for r in data.get("roles", []) if isinstance(r, str))
    return WebSession(
        subject=str(data.get("sub", "")),
        alias=str(data.get("alias", "")),
        roles=roles,
        csrf_token=str(data.get("csrf", "")),
        exp=exp,
    )


def is_https_request(request: Request) -> bool:
    if request.app.state.settings.cookie_secure:
        return True
    if request.url.scheme == "https":
        return True
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    return forwarded_proto.split(",")[0].strip().lower() == "https"


def set_session_cookie(response: Response, request: Request, token: str) -> None:
    settings = request.app.state.settings
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=settings.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/",
    )


def clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        samesite="lax",
        secure=is_https_request(request),
        path="/",
    )


async def resolve_web_session(request: Request) -> WebSession | None:
    """Resolve authenticated web session from signed cookie or Bearer JWT."""
    settings = request.app.state.settings
    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_val:
        session = decode_session(cookie_val, secret=settings.session_secret)
        if session is not None:
            return session

    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header.split(" ", 1)[1].strip()
        if token:
            verifier = request.app.state.jwks_client
            user = await verifier.verify_access_token(token)
            return WebSession(
                subject=user.subject,
                alias=user.alias,
                roles=user.roles,
                csrf_token="",
                exp=int(time.time()) + 60,
            )
    return None


def verify_csrf(request: Request, session: WebSession, form_csrf_token: str | None) -> None:
    """Enforce CSRF token verification on cookie-authenticated state-changing requests."""
    if SESSION_COOKIE_NAME not in request.cookies:
        return
    provided = (form_csrf_token or request.headers.get("X-CSRF-Token") or "").strip()
    if (
        not session.csrf_token
        or not provided
        or not hmac.compare_digest(provided, session.csrf_token)
    ):
        raise GatewayError(
            status_code=403,
            reason_code="CSRF_VALIDATION_FAILED",
            message="Проверка CSRF не пройдена. Обновите страницу и повторите действие.",
        )
