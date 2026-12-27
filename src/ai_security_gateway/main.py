"""FastAPI application factory for AI Security Gateway."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from ai_security_gateway.adapters.base import ModelAdapter
from ai_security_gateway.adapters.litellm_adapter import LiteLLMAdapter
from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.api.admin import router as admin_router
from ai_security_gateway.api.chat import router as chat_router
from ai_security_gateway.api.health import router as health_router
from ai_security_gateway.audit.logger import AuditRecorder
from ai_security_gateway.auth.jwks import JWKSVerifier
from ai_security_gateway.config import Settings, get_settings
from ai_security_gateway.errors import (
    GatewayError,
    error_response,
    http_exception_to_safe_response,
)
from ai_security_gateway.policy.engine import PolicyEngine


def _build_default_adapter(settings: Settings) -> ModelAdapter:
    if settings.model_adapter == "litellm":
        return LiteLLMAdapter(
            base_url=settings.litellm_base_url,
            api_key=settings.litellm_master_key,
            allowed_alias=settings.local_model_alias,
            timeout_seconds=settings.model_timeout_seconds,
            max_concurrency=settings.max_concurrent_model_calls,
        )
    return SimulatorAdapter()


def create_app(
    *,
    settings: Settings | None = None,
    adapter: ModelAdapter | None = None,
    jwks_client: JWKSVerifier | None = None,
    policy_engine: PolicyEngine | None = None,
    audit_recorder: AuditRecorder | None = None,
    db_health_check: Callable[[], Awaitable[bool]] | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    app = FastAPI(
        title="AI Security Gateway",
        version="0.1.0",
        docs_url="/docs",
        redoc_url=None,
    )

    app.state.settings = cfg
    app.state.adapter = adapter or _build_default_adapter(cfg)
    app.state.jwks_client = jwks_client or JWKSVerifier(
        jwks_url=cfg.keycloak_jwks_url,
        issuer=cfg.keycloak_issuer,
        audience=cfg.keycloak_audience,
        allowed_algorithms=cfg.jwt_allowed_algorithms,
        cache_ttl_seconds=cfg.jwks_cache_ttl_seconds,
        http_timeout_seconds=cfg.jwks_http_timeout_seconds,
    )
    if policy_engine is not None:
        app.state.policy_engine = policy_engine
    else:
        policy_path = Path(cfg.policy_path)
        app.state.policy_engine = (
            PolicyEngine.from_yaml_file(policy_path)
            if policy_path.exists()
            else PolicyEngine(None)
        )
    app.state.audit_recorder = audit_recorder or AuditRecorder()
    app.state.db_health_check = db_health_check

    @app.middleware("http")
    async def attach_request_id(
        request: Request,
        call_next: Callable[[Request], Awaitable[JSONResponse]],
    ) -> JSONResponse:
        request.state.request_id = str(uuid.uuid4())
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        return response

    @app.exception_handler(GatewayError)
    async def handle_gateway_error(request: Request, exc: GatewayError) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        return error_response(
            status_code=exc.status_code,
            reason_code=exc.reason_code,
            message=exc.message,
            request_id=request_id,
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        _exc: RequestValidationError,
    ) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        # Never echo raw user input in validation errors
        return error_response(
            status_code=422,
            reason_code="INVALID_SCHEMA",
            message="Тело запроса не соответствует допустимой схеме API.",
            request_id=request_id,
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        return http_exception_to_safe_response(exc, request_id)

    app.include_router(health_router)
    app.include_router(chat_router)
    app.include_router(admin_router)
    return app


app = create_app()
