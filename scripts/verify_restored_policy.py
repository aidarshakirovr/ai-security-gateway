#!/usr/bin/env python3
"""Вычисляет решения активной политики из JSON-снимка БД на контрольных данных."""

from __future__ import annotations

import json
import sys

import yaml

from ai_security_gateway.errors import GatewayError
from ai_security_gateway.policy.engine import PolicyEngine
from ai_security_gateway.policy.models import PolicyDocument
from ai_security_gateway.security.sanitizer import sanitize_chat_request


def main() -> None:
    rows = json.load(sys.stdin)
    if not isinstance(rows, list) or len(rows) != 1:
        raise SystemExit("Ожидалась ровно одна активная политика")
    policy = PolicyDocument.model_validate(yaml.safe_load(rows[0]))
    engine = PolicyEngine(policy)
    result: dict[str, object] = {"version": policy.version}
    for role in ("employee", "auditor", "admin"):
        roles = frozenset({role})
        result[f"chat:{role}"] = engine.evaluate_chat_access(roles, "local-chat").reason_code
    result["chat:unknown-model"] = engine.evaluate_chat_access(
        frozenset({"employee"}), "unknown-model"
    ).reason_code
    for name, text in (
        ("plain", "Как оформить заявку?"),
        ("email", "Мой контакт demo.user@example.invalid"),
        ("secret", "Проверь ключ " + "AKIA" + "IOSFODNN7EXAMPLE"),
    ):
        try:
            clean = sanitize_chat_request(
                request_id="restore-check",
                model_alias="local-chat",
                system_prompt="Тестовый системный промпт",
                messages=[("user", text)],
                max_tokens=64,
                block_secrets=policy.security.block_secrets,
                do_mask_pii=policy.security.mask_pii,
                allowed_pii_categories=frozenset(policy.security.allowed_pii_categories),
            )
            result[name] = [
                {"role": m.role, "content": m.content} for m in clean.clean_request.messages
            ]
        except GatewayError as exc:
            result[name] = {"status": exc.status_code, "reason": exc.reason_code}
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
