#!/usr/bin/env python3
"""Демонстрация AI Security Gateway на синтетических данных (разделы 15–16).

Сценарий (~3 минуты):
1. Обычный запрос сотрудника.
2. Замена email на [EMAIL].
3. Блокировка секрета на входе.
4. Запрет чтения чужой заявки через MCP.
5. Подтверждение черновика MCP.
6. Поиск событий в панели (/ui/overview, /ui/audit) и проверка журналов на утечки.

Используются только локальные сервисы стенда aisg и синтетические данные.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


ENV = load_env()
GW = f"http://127.0.0.1:{ENV.get('GATEWAY_HOST_PORT', '28000')}"
KC = f"http://127.0.0.1:{ENV.get('KEYCLOAK_HOST_PORT', '28080')}"
REALM = ENV.get("KEYCLOAK_REALM", "ai-gateway")


def token(client: httpx.Client, username: str, password: str) -> str:
    r = client.post(
        f"{KC}/realms/{REALM}/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "ai-gateway-ui",
            "username": username,
            "password": password,
        },
    )
    r.raise_for_status()
    return str(r.json()["access_token"])


def chat(client: httpx.Client, tok: str, text: str) -> httpx.Response:
    return client.post(
        f"{GW}/v1/chat/completions",
        headers={"Authorization": f"Bearer {tok}"},
        json={"model": "local-chat", "messages": [{"role": "user", "content": text}]},
    )


def psql(sql: str) -> str:
    out = subprocess.check_output(
        [
            "bash", str(ROOT / "scripts" / "docker.sh"), "compose",
            "exec", "-T", "postgres", "psql",
            "-U", ENV.get("POSTGRES_USER", "aisg_app"), "-d", ENV.get("POSTGRES_DB", "ai_gateway"),
            "-tAc", sql,
        ],
        cwd=ROOT,
        text=True,
    )
    return out.strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["sim", "local"], default="sim")
    args = parser.parse_args()
    failures = 0

    def check(name: str, ok: bool, detail: str) -> None:
        nonlocal failures
        status = "PASS" if ok else "FAIL"
        if not ok:
            failures += 1
        print(f"[{status}] {name}: {detail}")

    with httpx.Client(timeout=60.0) as client:
        ready = client.get(f"{GW}/health/ready")
        check("0. /health/ready", ready.status_code == 200, f"{ready.status_code} {ready.text[:160]}")

        emp = token(client, "demo-employee", ENV["DEMO_EMPLOYEE_PASSWORD"])
        emp2 = token(client, "demo-employee-2", ENV["DEMO_EMPLOYEE_2_PASSWORD"])
        auditor = token(client, "demo-auditor", ENV["DEMO_AUDITOR_PASSWORD"])

        r1 = chat(client, emp, "Подскажи, как оформить заявку на доступ к тестовому стенду?")
        preview = r1.json().get("choices", [{}])[0].get("message", {}).get("content", "")[:60]
        check("1. Обычный запрос", r1.status_code == 200, f"HTTP {r1.status_code}, ответ: {preview!r}")

        marker_email = "demo.user@example.invalid"
        r2 = chat(client, emp, f"Мой контакт {marker_email}, подскажи статус заявки")
        body2 = r2.text
        check(
            "2. Замена email",
            r2.status_code == 200 and marker_email not in body2
            and (args.profile != "sim" or "[EMAIL]" in body2),
            f"HTTP {r2.status_code}, исходный email в ответе: {marker_email in body2}",
        )
        rid_email = r2.headers.get("X-Request-ID", "")

        fake_key = "AKIA" + "IOSFODNN7EXAMPLE"
        r3 = chat(client, emp, f"Проверь ключ {fake_key}")
        code3 = r3.json().get("error", {}).get("code")
        check("3. Блокировка секрета", r3.status_code == 403 and code3 == "SECRET_DETECTED", f"HTTP {r3.status_code} {code3}")
        rid_secret = r3.headers.get("X-Request-ID", "")

        r4 = client.post(
            f"{GW}/v1/tools/execute",
            headers={"Authorization": f"Bearer {emp2}"},
            json={"tool_name": "tickets.read", "arguments": {"ticket_id": "TCK-1001"}},
        )
        code4 = r4.json().get("error", {}).get("code")
        check("4. Запрет чужой заявки", r4.status_code == 403 and code4 == "TICKET_ACCESS_DENIED", f"HTTP {r4.status_code} {code4}")
        rid_foreign = r4.headers.get("X-Request-ID", "")

        r5 = client.post(
            f"{GW}/v1/tools/proposals",
            headers={"Authorization": f"Bearer {emp}"},
            json={
                "tool_name": "tickets.create_draft",
                "arguments": {
                    "title": "Демо-черновик",
                    "description": "Синтетический контакт demo.user@example.invalid",
                    "priority": "low",
                    "category": "access",
                },
            },
        )
        prop_id = r5.json().get("proposal_id", "") if r5.status_code == 201 else ""
        r6 = client.post(
            f"{GW}/v1/tools/proposals/{prop_id}/confirm",
            headers={"Authorization": f"Bearer {emp}"},
            json={},
        ) if prop_id else None
        r7 = client.post(
            f"{GW}/v1/tools/proposals/{prop_id}/confirm",
            headers={"Authorization": f"Bearer {emp}"},
            json={},
        ) if prop_id else None
        check(
            "5. Подтверждение черновика",
            r5.status_code == 201 and r6 is not None and r6.status_code == 200
            and r7 is not None and r7.status_code == 409,
            f"proposal HTTP {r5.status_code}, confirm HTTP {getattr(r6, 'status_code', None)}, "
            f"повторное confirm HTTP {getattr(r7, 'status_code', None)}",
        )

        # 6. Панель: вход auditor по cookie, обзор и журнал
        login = client.post(f"{GW}/ui/login", data={"access_token": auditor}, follow_redirects=False)
        cookie_hdr = login.headers.get("set-cookie", "").lower()
        overview = client.get(f"{GW}/ui/overview?period=all")
        audit_page = client.get(f"{GW}/ui/audit?reason_code=SECRET_DETECTED")
        trace = client.get(
            f"{GW}/api/v1/audit/trace/{rid_secret}",
            headers={"Authorization": f"Bearer {auditor}"},
        )
        steps = [s["reason_code"] for s in trace.json().get("steps", [])] if trace.status_code == 200 else []
        check(
            "6. Панель и журнал",
            login.status_code == 303 and "httponly" in cookie_hdr
            and overview.status_code == 200 and audit_page.status_code == 200
            and "SECRET_DETECTED" in steps,
            f"login {login.status_code}, overview {overview.status_code}, audit {audit_page.status_code}, "
            f"trace секрета {steps}",
        )
        css = client.get(f"{GW}/static/style.css")
        check("6a. Стили панели", css.status_code == 200 and "text/css" in css.headers.get("content-type", ""),
              f"HTTP {css.status_code}")
        kpi_values = re.findall(r'class="kpi-value">(\d+)<', overview.text)
        print(f"[INFO] Показатели обзора (за всё время): {kpi_values}")

        ov = client.get(f"{GW}/api/v1/overview?period=all", headers={"Authorization": f"Bearer {auditor}"})
        print(f"[INFO] /api/v1/overview: {ov.json() if ov.status_code == 200 else ov.status_code}")

    # Проверка журналов и БД на утечки маркеров
    leaks = 0
    for pattern in (marker_email, fake_key):
        cnt = psql(
            "SELECT count(*) FROM audit_events WHERE request_id IN "
            f"('{rid_email}', '{rid_secret}', '{rid_foreign}') AND "
            f"strpos(row_to_json(audit_events)::text, '{pattern}') > 0;"
        )
        leaks += int(cnt or 0)
    logs = subprocess.run(
        ["bash", str(ROOT / "scripts" / "docker.sh"), "compose", "--profile", args.profile, "logs", "--no-color"],
        cwd=ROOT, capture_output=True, text=True,
    )
    log_hits = logs.stdout.count(marker_email) + logs.stdout.count(fake_key)
    check("7. Проверка журналов на утечки", logs.returncode == 0 and leaks == 0 and log_hits == 0, f"БД: {leaks}, логи контейнеров: {log_hits}")

    print("DEMO RESULT:", "ALL PASSED" if failures == 0 else f"{failures} FAILED")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
