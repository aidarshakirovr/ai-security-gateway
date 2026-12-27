"""Section 13 tests: OPS web panel, audit search, policy editor, diff, rollback, CSRF, RBAC."""

from __future__ import annotations

import re

from fastapi.testclient import TestClient

from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.audit.logger import AuditRecorder
from ai_security_gateway.main import create_app
from tests.conftest import TokenFactory


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match is not None, "CSRF token hidden field not found in HTML"
    return match.group(1)


def test_auditor_cannot_change_limit_and_admin_change_plus_rollback_keeps_both_versions(
    token_factory: TokenFactory,
) -> None:
    """Section 13 'Как проверить': auditor -> 403, admin changes and rolls back -> both in audit."""
    audit = AuditRecorder()
    app = create_app(
        adapter=SimulatorAdapter(),
        jwks_client=token_factory.make_verifier(),
        audit_recorder=audit,
    )
    client = TestClient(app)
    auditor_tok = token_factory.mint_token(username="demo-auditor", roles=["auditor"])
    admin_tok = token_factory.mint_token(username="demo-admin", roles=["admin"])

    current_resp = client.get(
        "/api/v1/policies/current",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert current_resp.status_code == 200
    doc = current_resp.json()["document"]
    assert doc["version"] == "1.0.0"

    # 1. Auditor attempts to modify limit directly via API -> 403
    modified = dict(doc)
    modified["roles"] = {
        **doc["roles"],
        "employee": {**doc["roles"]["employee"], "rate_limit_per_minute": 25},
    }
    aud_attempt = client.post(
        "/api/v1/policies/publish",
        headers={"Authorization": f"Bearer {auditor_tok}"},
        json={
            "base_version": "1.0.0",
            "comment": "Несанкционированная попытка аудитора",
            "policy": modified,
        },
    )
    assert aud_attempt.status_code == 403
    assert aud_attempt.json()["error"]["code"] == "POLICY_ACCESS_FORBIDDEN"

    # 2. Admin publishes limit change (10 -> 25) -> creates 1.0.1
    pub_resp = client.post(
        "/api/v1/policies/publish",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={
            "base_version": "1.0.0",
            "comment": "Увеличение минутного лимита на период нагрузки",
            "policy": modified,
        },
    )
    assert pub_resp.status_code == 200
    pub_data = pub_resp.json()
    assert pub_data["version"] == "1.0.1"
    assert pub_data["author"] == "demo-admin"
    assert any(d["field"] == "roles.employee.rate_limit_per_minute" for d in pub_data["diff"])

    # 3. Admin rolls back to 1.0.0 -> creates NEW version 1.0.2 (never overwrites 1.0.1)
    rb_resp = client.post(
        "/api/v1/policies/rollback",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={
            "base_version": "1.0.1",
            "target_version": "1.0.0",
            "comment": "Возврат стандартного лимита после завершения нагрузки",
        },
    )
    assert rb_resp.status_code == 200
    rb_data = rb_resp.json()
    assert rb_data["version"] == "1.0.2"
    assert rb_data["restored_from"] == "1.0.0"

    # Both versions (1.0.0, 1.0.1, 1.0.2) exist in policy version history
    vers_resp = client.get(
        "/api/v1/policies/versions",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert vers_resp.status_code == 200
    version_ids = [v["version"] for v in vers_resp.json()["versions"]]
    assert {"1.0.0", "1.0.1", "1.0.2"}.issubset(set(version_ids))

    # Both policy change events recorded in audit log
    policy_events = [e for e in audit.events if e.stage == "policy_admin"]
    assert [e.policy_version for e in policy_events] == ["1.0.1", "1.0.2"]
    assert [e.reason_code for e in policy_events] == ["POLICY_PUBLISHED", "POLICY_ROLLED_BACK"]


def test_policy_editor_blocks_disabling_secret_check_and_enforces_version_conflict(
    token_factory: TokenFactory,
) -> None:
    app = create_app(
        adapter=SimulatorAdapter(),
        jwks_client=token_factory.make_verifier(),
    )
    client = TestClient(app)
    admin_tok = token_factory.mint_token(username="demo-admin", roles=["admin"])
    doc = client.get(
        "/api/v1/policies/current",
        headers={"Authorization": f"Bearer {admin_tok}"},
    ).json()["document"]

    # Attempt to disable mandatory secret checks -> 422
    bad_doc = {**doc, "security": {**doc["security"], "block_secrets": False}}
    r_sec = client.post(
        "/api/v1/policies/publish",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"base_version": "1.0.0", "comment": "Попытка отключить секреты", "policy": bad_doc},
    )
    assert r_sec.status_code == 422
    assert r_sec.json()["error"]["code"] == "MANDATORY_SECRET_CHECK_REQUIRED"

    # Missing comment -> 422
    r_noc = client.post(
        "/api/v1/policies/publish",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"base_version": "1.0.0", "comment": " ", "policy": doc},
    )
    assert r_noc.status_code == 422
    assert r_noc.json()["error"]["code"] == "COMMENT_REQUIRED"

    # Draft & impact comparison works
    cand = {
        **doc,
        "roles": {
            **doc["roles"],
            "employee": {**doc["roles"]["employee"], "rate_limit_per_minute": 5},
        },
    }
    r_draft = client.post(
        "/api/v1/policies/draft",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"base_version": "1.0.0", "comment": "Черновик снижения лимита", "policy": cand},
    )
    assert r_draft.status_code == 200
    comp = r_draft.json()["comparison"]
    assert any(c["field"] == "roles.employee.rate_limit_per_minute" for c in comp["changes"])
    assert any(t["case_id"] == "employee_chat_local" and t["changed"] for t in comp["test_impacts"])

    # Publish 1.0.1, then stale base_version=1.0.0 -> 409 conflict
    assert (
        client.post(
            "/api/v1/policies/publish",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"base_version": "1.0.0", "comment": "Снижение лимита до 5", "policy": cand},
        ).status_code
        == 200
    )
    r_conflict = client.post(
        "/api/v1/policies/publish",
        headers={"Authorization": f"Bearer {admin_tok}"},
        json={"base_version": "1.0.0", "comment": "Устаревшее изменение", "policy": doc},
    )
    assert r_conflict.status_code == 409
    assert r_conflict.json()["error"]["code"] == "POLICY_VERSION_CONFLICT"


def test_overview_and_audit_search_show_real_measured_data_without_dialog_text(
    token_factory: TokenFactory,
) -> None:
    audit = AuditRecorder()
    app = create_app(
        adapter=SimulatorAdapter(),
        jwks_client=token_factory.make_verifier(),
        audit_recorder=audit,
    )
    client = TestClient(app)
    emp_tok = token_factory.mint_token(sub="u-emp-1", username="emp-1", roles=["employee"])
    aud_tok = token_factory.mint_token(sub="u-aud-1", username="aud-1", roles=["auditor"])

    # 1. Clean chat request with PII email
    dialog_marker = "секретный-текст-не-для-журнала"
    r1 = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {emp_tok}"},
        json={
            "model": "local-chat",
            "messages": [
                {"role": "user", "content": f"Контакт ivan.petrov@example.com и {dialog_marker}"}
            ],
        },
    )
    assert r1.status_code == 200
    req_id_1 = r1.headers["X-Request-ID"]

    # 2. Blocked secret request (runtime constructed fake key so gitleaks stays clean)
    fake_secret = "AKIA" + "IOSFODNN7EXAMPLE"
    r2 = client.post(
        "/v1/chat/completions",
        headers={"Authorization": f"Bearer {emp_tok}"},
        json={
            "model": "local-chat",
            "messages": [{"role": "user", "content": f"Ключ доступа: {fake_secret}"}],
        },
    )
    assert r2.status_code == 403

    # Verify overview reflects exact real counts (2 chat requests, 1 block, 1 secret, 1 PII)
    ov = client.get(
        "/api/v1/overview?period=24h",
        headers={"Authorization": f"Bearer {aud_tok}"},
    )
    assert ov.status_code == 200
    data = ov.json()
    assert data["chat_requests"] == 2
    assert data["policy_blocks"] == 1
    assert data["secrets_input"] >= 1
    assert data["pii_masked_input"] == 1
    assert data["active_users"] == 1

    # Verify audit search by request_id and stage, without dialog text
    search = client.get(
        f"/api/v1/audit/events?request_id={req_id_1}&stage=input_security",
        headers={"Authorization": f"Bearer {aud_tok}"},
    )
    assert search.status_code == 200
    assert search.json()["count"] == 1
    assert search.json()["events"][0]["reason_code"] == "PII_MASKED_INPUT"
    assert dialog_marker not in search.text

    trace = client.get(
        f"/api/v1/audit/trace/{req_id_1}",
        headers={"Authorization": f"Bearer {aud_tok}"},
    )
    assert trace.status_code == 200
    stages = [s["stage"] for s in trace.json()["steps"]]
    assert stages == ["input_security", "model_call", "model_call"]


def test_web_ui_session_cookie_flags_csrf_and_server_side_rbac(
    token_factory: TokenFactory,
) -> None:
    app = create_app(
        adapter=SimulatorAdapter(),
        jwks_client=token_factory.make_verifier(),
    )
    client = TestClient(app, base_url="https://testserver")
    admin_tok = token_factory.mint_token(username="demo-admin", roles=["admin"])
    auditor_tok = token_factory.mint_token(username="demo-auditor", roles=["auditor"])

    # Login over HTTPS -> cookie must have HttpOnly, SameSite=lax, Secure
    login_resp = client.post(
        "/ui/login",
        headers={"X-Forwarded-Proto": "https"},
        data={"access_token": admin_tok},
        follow_redirects=False,
    )
    assert login_resp.status_code == 303
    set_cookie = login_resp.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie
    assert "secure" in set_cookie

    # Admin can view /ui/policies, but CANNOT view /ui/audit (403)
    pol_page = client.get("/ui/policies")
    assert pol_page.status_code == 200
    assert "Управление политиками" in pol_page.text
    csrf_token = _extract_csrf(pol_page.text)

    aud_page_as_admin = client.get("/ui/audit")
    assert aud_page_as_admin.status_code == 403

    # Cookie-based POST without CSRF token -> 403 CSRF_VALIDATION_FAILED
    bad_csrf = client.post(
        "/ui/policies/draft",
        data={
            "base_version": "1.0.0",
            "employee_models": "local-chat",
            "employee_tools": "tickets.read",
            "employee_rate_limit": "8",
            "max_response_tokens": "1024",
            "mask_pii": "true",
            "comment": "Без CSRF",
        },
    )
    assert bad_csrf.status_code == 403
    assert bad_csrf.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

    # Cookie-based POST with valid CSRF token -> 200 with diff preview
    ok_draft = client.post(
        "/ui/policies/draft",
        data={
            "csrf_token": csrf_token,
            "base_version": "1.0.0",
            "employee_models": "local-chat",
            "employee_tools": "tickets.read",
            "employee_rate_limit": "8",
            "max_response_tokens": "1024",
            "mask_pii": "true",
            "comment": "Тест через веб-панель",
        },
    )
    assert ok_draft.status_code == 200
    assert "Сравнение черновика" in ok_draft.text

    # Auditor login: can access /ui/audit, gets 403 on /ui/policies
    client2 = TestClient(app)
    client2.post("/ui/login", data={"access_token": auditor_tok}, follow_redirects=False)
    assert client2.get("/ui/audit").status_code == 200
    assert client2.get("/ui/policies").status_code == 403
