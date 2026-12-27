"""FastAPI application factory for AI Security Gateway."""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ai_security_gateway.adapters.base import ModelAdapter
from ai_security_gateway.adapters.litellm_adapter import LiteLLMAdapter
from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.api.admin import router as admin_router
from ai_security_gateway.api.chat import router as chat_router
from ai_security_gateway.api.health import router as health_router
from ai_security_gateway.api.tools import router as tools_router
from ai_security_gateway.audit.logger import AuditRecorder, AuditStore, PostgresAuditRecorder
from ai_security_gateway.auth.jwks import JWKSVerifier
from ai_security_gateway.config import Settings, get_settings
from ai_security_gateway.db.base import check_database_health, create_engine_and_sessionmaker
from ai_security_gateway.errors import (
    GatewayError,
    error_response,
    http_exception_to_safe_response,
)
from ai_security_gateway.mcp.client import MCPClientProtocol, MCPTicketsClient
from ai_security_gateway.mcp.proposals import (
    InMemoryProposalStore,
    PostgresProposalStore,
    ProposalStore,
)
from ai_security_gateway.mcp.registry import ToolRegistry
from ai_security_gateway.metrics.prometheus import start_internal_metrics_server
from ai_security_gateway.policy.engine import PolicyEngine
from ai_security_gateway.policy.manager import (
    InMemoryPolicyStore,
    PolicyManager,
    PolicyStore,
    PostgresPolicyStore,
)
from ai_security_gateway.quota.store import InMemoryQuotaStore, PostgresQuotaStore, QuotaStore
from ai_security_gateway.security.secrets import SecretInspector
from ai_security_gateway.web.routes import router as web_router


class RequestBodySizeLimitMiddleware:
    """ASGI middleware enforcing maximum raw byte size BEFORE JSON parsing."""

    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = str(uuid.uuid4())
        scope.setdefault("state", {})["request_id"] = request_id

        for header_name, header_val in scope.get("headers", ()):
            if header_name.lower() == b"content-length":
                try:
                    declared = int(header_val.decode("ascii"))
                except ValueError:
                    declared = 0
                if declared > self.max_body_bytes:
                    resp = error_response(
                        status_code=413,
                        reason_code="PAYLOAD_TOO_LARGE",
                        message="Размер тела запроса превышает допустимый предел.",
                        request_id=request_id,
                    )
                    resp.headers["X-Request-ID"] = request_id
                    await resp(scope, receive, send)
                    return

        chunks: list[bytes] = []
        total_bytes = 0
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total_bytes += len(chunk)
            if total_bytes > self.max_body_bytes:
                resp = error_response(
                    status_code=413,
                    reason_code="PAYLOAD_TOO_LARGE",
                    message="Размер тела запроса превышает допустимый предел.",
                    request_id=request_id,
                )
                resp.headers["X-Request-ID"] = request_id
                await resp(scope, receive, send)
                return
            chunks.append(chunk)
            more_body = bool(message.get("more_body", False))

        full_body = b"".join(chunks)
        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, replay_receive, send)


def _build_default_adapter(settings: Settings) -> ModelAdapter:
    if settings.model_adapter == "litellm":
        return LiteLLMAdapter(
            base_url=settings.litellm_base_url,
            api_key=settings.litellm_master_key,
            timeout_seconds=settings.model_timeout_seconds,
        )
    return SimulatorAdapter()


def create_app(
    *,
    settings: Settings | None = None,
    adapter: ModelAdapter | None = None,
    jwks_client: JWKSVerifier | None = None,
    policy_engine: PolicyEngine | None = None,
    policy_store: PolicyStore | None = None,
    quota_store: QuotaStore | None = None,
    audit_recorder: AuditStore | None = None,
    security_inspector: SecretInspector | None = None,
    tool_registry: ToolRegistry | None = None,
    mcp_client: MCPClientProtocol | None = None,
    proposal_store: ProposalStore | None = None,
    db_health_check: Callable[[], Awaitable[bool]] | None = None,
    use_postgres_lifespan: bool = False,
) -> FastAPI:
    cfg = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        engine = None
        if use_postgres_lifespan:
            if cfg.metrics_enabled:
                start_internal_metrics_server(cfg.metrics_port)
            engine, session_factory = create_engine_and_sessionmaker(cfg.database_url)
            application.state.db_engine = engine
            if quota_store is None:
                application.state.quota_store = PostgresQuotaStore(session_factory)
            if audit_recorder is None:
                application.state.audit_recorder = PostgresAuditRecorder(session_factory)
            if proposal_store is None:
                application.state.proposal_store = PostgresProposalStore(session_factory)
            if policy_store is None:
                pg_policy_store = PostgresPolicyStore(session_factory)
                application.state.policy_manager = PolicyManager(
                    application.state.policy_engine, pg_policy_store
                )
                await application.state.policy_manager.load_active()
            if db_health_check is None:
                application.state.db_health_check = lambda: check_database_health(engine)
        try:
            yield
        finally:
            if engine is not None:
                await engine.dispose()

    # Disable verbose HTTP/DB payload logging across libraries
    for noisy_logger in ("httpx", "httpcore", "sqlalchemy.engine", "uvicorn.access"):
        logging.getLogger(noisy_logger).setLevel(logging.WARNING)

    app = FastAPI(
        title="AI Security Gateway",
        version="0.1.0",
        debug=False,
        docs_url="/docs",
        redoc_url=None,
        lifespan=lifespan,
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
    initial_p_store: PolicyStore = policy_store or InMemoryPolicyStore(
        app.state.policy_engine.document if app.state.policy_engine.is_loaded else None
    )
    app.state.policy_manager = PolicyManager(app.state.policy_engine, initial_p_store)
    app.state.quota_store = quota_store or InMemoryQuotaStore()
    app.state.audit_recorder = audit_recorder or AuditRecorder()
    app.state.security_inspector = (
        security_inspector if security_inspector is not None else SecretInspector()
    )
    if tool_registry is not None:
        app.state.tool_registry = tool_registry
    else:
        tools_path = Path(cfg.mcp_tools_config_path)
        app.state.tool_registry = (
            ToolRegistry.from_yaml_file(tools_path) if tools_path.exists() else None
        )
    app.state.mcp_client = mcp_client or MCPTicketsClient(
        base_url=cfg.mcp_tickets_base_url,
        service_token=cfg.mcp_service_token,
        timeout_seconds=cfg.mcp_timeout_seconds,
        max_result_chars=cfg.mcp_max_result_chars,
    )
    app.state.proposal_store = proposal_store or InMemoryProposalStore()
    app.state.db_health_check = db_health_check
    app.state.model_semaphore = asyncio.Semaphore(cfg.max_concurrent_model_calls)

    app.add_middleware(
        RequestBodySizeLimitMiddleware,
        max_body_bytes=cfg.max_request_body_bytes,
    )

    @app.middleware("http")
    async def attach_request_id(
        request: Request,
        call_next: Callable[[Request], Awaitable[JSONResponse]],
    ) -> JSONResponse:
        if not hasattr(request.state, "request_id"):
            request.state.request_id = str(uuid.uuid4())
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        path = request.url.path
        if path.startswith("/ui") or path.startswith("/static"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; style-src 'self'; img-src 'self'; "
                "form-action 'self'; frame-ancestors 'none'"
            )
            response.headers["Cache-Control"] = "no-store"
        elif not path.startswith("/docs") and path != "/openapi.json":
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'"
            )
            response.headers["Cache-Control"] = "no-store"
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

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, _exc: Exception) -> JSONResponse:
        request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        return error_response(
            status_code=500,
            reason_code="INTERNAL_ERROR",
            message="Внутренняя ошибка шлюза. Повторите попытку позже.",
            request_id=request_id,
        )

    static_dir = Path(__file__).parent / "web" / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    app.include_router(health_router)
    app.include_router(chat_router)
    app.include_router(admin_router)
    app.include_router(tools_router)
    app.include_router(web_router)
    return app


app = create_app(use_postgres_lifespan=True)
