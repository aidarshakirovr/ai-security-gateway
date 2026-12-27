"""FastAPI + Jinja2 web panel routes for Overview, Audit Log, and Policy Management."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from ai_security_gateway.audit.logger import ALLOWED_STAGES, PostgresAuditRecorder
from ai_security_gateway.errors import GatewayError
from ai_security_gateway.metrics.aggregates import (
    compute_overview_from_events,
    compute_overview_from_postgres,
)
from ai_security_gateway.policy.models import PolicyDocument
from ai_security_gateway.web.session import (
    WebSession,
    clear_session_cookie,
    encode_session,
    resolve_web_session,
    set_session_cookie,
    verify_csrf,
)

TEMPLATES_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(tags=["web-ui"])


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


def _role_flags(request: Request, session: WebSession | None) -> dict[str, bool]:
    if session is None:
        return {"can_read_audit": False, "can_manage_policies": False}
    engine = request.app.state.policy_engine
    return {
        "can_read_audit": engine.can_read_audit(session.roles),
        "can_manage_policies": engine.can_manage_policies(session.roles),
    }


def _policy_to_form_vals(doc: PolicyDocument, comment: str = "") -> dict[str, object]:
    emp = doc.roles.get("employee")
    model = doc.models.get("local-chat")
    return {
        "employee_models": ", ".join(emp.allowed_models) if emp else "",
        "employee_tools": ", ".join(emp.allowed_tools) if emp else "",
        "employee_rate_limit": emp.rate_limit_per_minute if emp else 10,
        "max_response_tokens": model.max_response_tokens if model else 1024,
        "mask_pii": doc.security.mask_pii,
        "comment": comment,
    }


def _build_candidate_from_form(
    current: PolicyDocument,
    *,
    employee_models: str,
    employee_tools: str,
    employee_rate_limit: int,
    max_response_tokens: int,
    mask_pii: str,
    block_secrets: str = "true",
) -> PolicyDocument:
    data = current.model_dump()
    models_list = [m.strip() for m in employee_models.split(",") if m.strip()]
    tools_list = [t.strip() for t in employee_tools.split(",") if t.strip()]
    if "employee" in data["roles"]:
        data["roles"]["employee"]["allowed_models"] = models_list
        data["roles"]["employee"]["allowed_tools"] = tools_list
        data["roles"]["employee"]["rate_limit_per_minute"] = max(0, int(employee_rate_limit))
    if "local-chat" in data["models"]:
        data["models"]["local-chat"]["max_response_tokens"] = int(max_response_tokens)
    data["security"]["mask_pii"] = mask_pii.lower() == "true"
    data["security"]["block_secrets"] = block_secrets.lower() == "true"
    return PolicyDocument.model_validate(data)


@router.get("/ui", include_in_schema=False)
async def ui_root() -> RedirectResponse:
    return RedirectResponse(url="/ui/overview", status_code=302)


@router.get("/ui/login", response_class=HTMLResponse, include_in_schema=False)
async def ui_login_page(request: Request) -> HTMLResponse:
    session = await resolve_web_session(request)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"session": session, "active_tab": "login", **_role_flags(request, session)},
    )


@router.post("/ui/login", include_in_schema=False)
async def ui_login_submit(
    request: Request,
    access_token: Annotated[str, Form()],
) -> Response:
    verifier = request.app.state.jwks_client
    try:
        user = await verifier.verify_access_token(access_token.strip())
    except GatewayError as exc:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=exc.status_code,
            context={
                "session": None,
                "active_tab": "login",
                "flash_err": exc.message,
                "can_read_audit": False,
                "can_manage_policies": False,
            },
        )
    engine = request.app.state.policy_engine
    if not (engine.can_read_audit(user.roles) or engine.can_manage_policies(user.roles)):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=403,
            context={
                "session": None,
                "active_tab": "login",
                "flash_err": "Доступ к веб-панели разрешён только ролям auditor и admin.",
                "can_read_audit": False,
                "can_manage_policies": False,
            },
        )
    settings = request.app.state.settings
    cookie_val, _csrf = encode_session(
        user, secret=settings.session_secret, ttl_seconds=settings.session_ttl_seconds
    )
    resp = RedirectResponse(url="/ui/overview", status_code=303)
    set_session_cookie(resp, request, cookie_val)
    return resp


@router.post("/ui/logout", include_in_schema=False)
async def ui_logout(
    request: Request,
    csrf_token: Annotated[str | None, Form()] = None,
) -> Response:
    session = await resolve_web_session(request)
    if session is not None:
        verify_csrf(request, session, csrf_token)
    resp = RedirectResponse(url="/ui/login", status_code=303)
    clear_session_cookie(resp, request)
    return resp


@router.get("/ui/overview", response_class=HTMLResponse, include_in_schema=False)
async def ui_overview(
    request: Request,
    period: Annotated[str, Query()] = "24h",
) -> Response:
    session = await resolve_web_session(request)
    if session is None:
        return RedirectResponse(url="/ui/login", status_code=302)
    flags = _role_flags(request, session)
    if not (flags["can_read_audit"] or flags["can_manage_policies"]):
        raise GatewayError(
            status_code=403,
            reason_code="UI_ACCESS_FORBIDDEN",
            message="Доступ к обзору разрешён только ролям auditor и admin.",
        )

    recorder = request.app.state.audit_recorder
    if isinstance(recorder, PostgresAuditRecorder):
        async with recorder.session_factory() as db_session:
            metrics = await compute_overview_from_postgres(db_session, period=period)
    else:
        events = await recorder.list_events(limit=50000)
        metrics = compute_overview_from_events(events, period=period)

    return templates.TemplateResponse(
        request=request,
        name="overview.html",
        context={
            "session": session,
            "active_tab": "overview",
            "metrics": metrics,
            "policy_version": request.app.state.policy_engine.version,
            "rules_version": request.app.state.security_inspector.rules_version,
            **flags,
        },
    )


@router.get("/ui/audit", response_class=HTMLResponse, include_in_schema=False)
async def ui_audit(
    request: Request,
    request_id: Annotated[str | None, Query()] = None,
    stage: Annotated[str | None, Query()] = None,
    reason_code: Annotated[str | None, Query()] = None,
    decision: Annotated[str | None, Query()] = None,
    from_utc: Annotated[str | None, Query()] = None,
    to_utc: Annotated[str | None, Query()] = None,
) -> Response:
    session = await resolve_web_session(request)
    if session is None:
        return RedirectResponse(url="/ui/login", status_code=302)
    flags = _role_flags(request, session)
    if not flags["can_read_audit"]:
        raise GatewayError(
            status_code=403,
            reason_code="AUDIT_ACCESS_FORBIDDEN",
            message="Доступ к журналу аудита разрешён только роли auditor.",
        )

    recorder = request.app.state.audit_recorder
    clean_req_id = request_id.strip() if request_id else None
    clean_stage = stage.strip() if stage else None
    clean_reason = reason_code.strip() if reason_code else None
    clean_decision = decision.strip() if decision else None
    events = await recorder.search_events(
        request_id=clean_req_id,
        stage=clean_stage,
        reason_code=clean_reason,
        decision=clean_decision,
        from_utc=_parse_iso_dt(from_utc),
        to_utc=_parse_iso_dt(to_utc),
        limit=200,
    )
    trace_events = await recorder.get_trace(clean_req_id) if clean_req_id else []

    return templates.TemplateResponse(
        request=request,
        name="audit.html",
        context={
            "session": session,
            "active_tab": "audit",
            "events": events,
            "trace_events": trace_events,
            "trace_request_id": clean_req_id,
            "stages": sorted(ALLOWED_STAGES),
            "filters": {
                "request_id": clean_req_id,
                "stage": clean_stage,
                "reason_code": clean_reason,
                "decision": clean_decision,
                "from_utc": from_utc,
                "to_utc": to_utc,
            },
            **flags,
        },
    )


@router.get("/ui/policies", response_class=HTMLResponse, include_in_schema=False)
async def ui_policies(request: Request) -> Response:
    session = await resolve_web_session(request)
    if session is None:
        return RedirectResponse(url="/ui/login", status_code=302)
    flags = _role_flags(request, session)
    if not flags["can_manage_policies"]:
        raise GatewayError(
            status_code=403,
            reason_code="POLICY_ACCESS_FORBIDDEN",
            message="Управление политиками разрешено только роли admin.",
        )

    manager = request.app.state.policy_manager
    versions = await manager.list_versions()
    active_doc = request.app.state.policy_engine.document
    return templates.TemplateResponse(
        request=request,
        name="policies.html",
        context={
            "session": session,
            "active_tab": "policies",
            "active_policy": active_doc,
            "form_vals": _policy_to_form_vals(active_doc),
            "versions": versions,
            "comparison": None,
            **flags,
        },
    )


@router.post("/ui/policies/draft", response_class=HTMLResponse, include_in_schema=False)
async def ui_policies_draft(
    request: Request,
    base_version: Annotated[str, Form()],
    employee_models: Annotated[str, Form()],
    employee_tools: Annotated[str, Form()],
    employee_rate_limit: Annotated[int, Form()],
    max_response_tokens: Annotated[int, Form()],
    mask_pii: Annotated[str, Form()] = "true",
    block_secrets: Annotated[str, Form()] = "true",
    comment: Annotated[str, Form()] = "",
    csrf_token: Annotated[str | None, Form()] = None,
) -> Response:
    session = await resolve_web_session(request)
    if session is None:
        return RedirectResponse(url="/ui/login", status_code=302)
    flags = _role_flags(request, session)
    if not flags["can_manage_policies"]:
        raise GatewayError(
            status_code=403,
            reason_code="POLICY_ACCESS_FORBIDDEN",
            message="Управление политиками разрешено только роли admin.",
        )
    verify_csrf(request, session, csrf_token)

    manager = request.app.state.policy_manager
    active_doc = request.app.state.policy_engine.document
    candidate = _build_candidate_from_form(
        active_doc,
        employee_models=employee_models,
        employee_tools=employee_tools,
        employee_rate_limit=employee_rate_limit,
        max_response_tokens=max_response_tokens,
        mask_pii=mask_pii,
        block_secrets=block_secrets,
    )
    _draft, comparison = await manager.save_draft(
        base_version=base_version,
        candidate=candidate,
        author=session.alias,
        comment=comment,
    )
    versions = await manager.list_versions()
    return templates.TemplateResponse(
        request=request,
        name="policies.html",
        context={
            "session": session,
            "active_tab": "policies",
            "active_policy": active_doc,
            "form_vals": _policy_to_form_vals(candidate, comment=comment),
            "versions": versions,
            "comparison": comparison,
            "flash_ok": (
                "Черновик сохранён. Проверьте отличия и влияние на контрольные примеры."
            ),
            **flags,
        },
    )


@router.post("/ui/policies/publish", response_class=HTMLResponse, include_in_schema=False)
async def ui_policies_publish(
    request: Request,
    base_version: Annotated[str, Form()],
    employee_models: Annotated[str, Form()],
    employee_tools: Annotated[str, Form()],
    employee_rate_limit: Annotated[int, Form()],
    max_response_tokens: Annotated[int, Form()],
    mask_pii: Annotated[str, Form()] = "true",
    block_secrets: Annotated[str, Form()] = "true",
    comment: Annotated[str, Form()] = "",
    csrf_token: Annotated[str | None, Form()] = None,
) -> Response:
    session = await resolve_web_session(request)
    if session is None:
        return RedirectResponse(url="/ui/login", status_code=302)
    flags = _role_flags(request, session)
    if not flags["can_manage_policies"]:
        raise GatewayError(
            status_code=403,
            reason_code="POLICY_ACCESS_FORBIDDEN",
            message="Управление политиками разрешено только роли admin.",
        )
    verify_csrf(request, session, csrf_token)

    manager = request.app.state.policy_manager
    active_doc = request.app.state.policy_engine.document
    candidate = _build_candidate_from_form(
        active_doc,
        employee_models=employee_models,
        employee_tools=employee_tools,
        employee_rate_limit=employee_rate_limit,
        max_response_tokens=max_response_tokens,
        mask_pii=mask_pii,
        block_secrets=block_secrets,
    )
    record = await manager.publish(
        base_version=base_version,
        candidate=candidate,
        author=session.alias,
        comment=comment,
    )
    await request.app.state.audit_recorder.record(
        request_id=request.state.request_id,
        user_alias=session.alias,
        model_alias="policy",
        stage="policy_admin",
        decision="allow",
        reason_code="POLICY_PUBLISHED",
        policy_version=record.version,
        duration_ms=0,
    )
    versions = await manager.list_versions()
    new_active = request.app.state.policy_engine.document
    return templates.TemplateResponse(
        request=request,
        name="policies.html",
        context={
            "session": session,
            "active_tab": "policies",
            "active_policy": new_active,
            "form_vals": _policy_to_form_vals(new_active),
            "versions": versions,
            "comparison": None,
            "flash_ok": f"Опубликована новая версия политики {record.version}.",
            **flags,
        },
    )


@router.post("/ui/policies/rollback", response_class=HTMLResponse, include_in_schema=False)
async def ui_policies_rollback(
    request: Request,
    base_version: Annotated[str, Form()],
    target_version: Annotated[str, Form()],
    comment: Annotated[str, Form()] = "",
    csrf_token: Annotated[str | None, Form()] = None,
) -> Response:
    session = await resolve_web_session(request)
    if session is None:
        return RedirectResponse(url="/ui/login", status_code=302)
    flags = _role_flags(request, session)
    if not flags["can_manage_policies"]:
        raise GatewayError(
            status_code=403,
            reason_code="POLICY_ACCESS_FORBIDDEN",
            message="Управление политиками разрешено только роли admin.",
        )
    verify_csrf(request, session, csrf_token)

    manager = request.app.state.policy_manager
    record = await manager.rollback(
        target_version=target_version,
        base_version=base_version,
        author=session.alias,
        comment=comment,
    )
    await request.app.state.audit_recorder.record(
        request_id=request.state.request_id,
        user_alias=session.alias,
        model_alias="policy",
        stage="policy_admin",
        decision="allow",
        reason_code="POLICY_ROLLED_BACK",
        policy_version=record.version,
        duration_ms=0,
    )
    versions = await manager.list_versions()
    new_active = request.app.state.policy_engine.document
    return templates.TemplateResponse(
        request=request,
        name="policies.html",
        context={
            "session": session,
            "active_tab": "policies",
            "active_policy": new_active,
            "form_vals": _policy_to_form_vals(new_active),
            "versions": versions,
            "comparison": None,
            "flash_ok": (
                f"Выполнен откат к {target_version}: создана новая версия {record.version}."
            ),
            **flags,
        },
    )
