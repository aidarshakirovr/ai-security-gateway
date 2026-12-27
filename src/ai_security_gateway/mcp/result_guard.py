"""Untrusted MCP tool output validation, size limiting, secret blocking, and PII masking."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from ai_security_gateway.errors import GatewayError
from ai_security_gateway.mcp.registry import DraftCreateResult, TicketReadResult
from ai_security_gateway.security.normalize import AmbiguousNormalizationError
from ai_security_gateway.security.pii import mask_pii
from ai_security_gateway.security.secrets import (
    SecretInspector,
    SecretInspectorError,
    SecretRulesNotLoadedError,
)


@dataclass(frozen=True)
class SafeToolOutput:
    data: dict[str, Any]
    masked_counts: dict[str, int]


def _inspect_and_mask_text_fields(
    *,
    fields: list[tuple[str, str]],
    block_secrets: bool,
    do_mask_pii: bool,
    allowed_pii_categories: frozenset[str],
    inspector: SecretInspector,
) -> tuple[dict[str, str], dict[str, int]]:
    if block_secrets:
        try:
            hits = inspector.detect_across_messages(fields)
        except (SecretRulesNotLoadedError, SecretInspectorError) as exc:
            raise GatewayError(
                status_code=503,
                reason_code="SECURITY_INSPECTOR_UNAVAILABLE",
                message="Проверка безопасности ответа инструмента временно недоступна.",
            ) from exc
        except Exception as exc:
            raise GatewayError(
                status_code=503,
                reason_code="SECURITY_INSPECTOR_ERROR",
                message="Сбой анализатора безопасности при проверке ответа инструмента.",
            ) from exc
        if hits:
            raise GatewayError(
                status_code=403,
                reason_code="TOOL_OUTPUT_BLOCKED",
                secret_matches_count=len(hits),
                message=(
                    "Ответ инструмента заблокирован: в данных заявки обнаружен возможный секрет."
                ),
            )

    cleaned: dict[str, str] = {}
    masked_counts: dict[str, int] = {}
    for key, text in fields:
        if do_mask_pii:
            try:
                res = mask_pii(text, allowed_categories=allowed_pii_categories)
            except AmbiguousNormalizationError as exc:
                raise GatewayError(
                    status_code=403,
                    reason_code="TOOL_OUTPUT_BLOCKED",
                    message=(
                        "Ответ инструмента заблокирован: не удалось однозначно "
                        "обезличить персональные данные."
                    ),
                ) from exc
            cleaned[key] = res.masked_text
            for cat, cnt in res.counts_by_category.items():
                masked_counts[cat] = masked_counts.get(cat, 0) + cnt
        else:
            cleaned[key] = text

    return cleaned, masked_counts


def validate_and_sanitize_ticket_read(
    raw: dict[str, Any],
    *,
    max_result_chars: int,
    block_secrets: bool = True,
    do_mask_pii: bool = True,
    allowed_pii_categories: frozenset[str] = frozenset({"EMAIL", "PHONE"}),
    secret_inspector: SecretInspector | None = None,
) -> SafeToolOutput:
    """Validate tickets.read output against strict schema, size limit, secrets, and PII."""
    serialized = json.dumps(raw, ensure_ascii=False)
    if len(serialized) > max_result_chars:
        raise GatewayError(
            status_code=502,
            reason_code="TOOL_OUTPUT_TOO_LARGE",
            message="Ответ инструмента превышает допустимый размер.",
        )

    try:
        parsed = TicketReadResult.model_validate(raw)
    except ValidationError as exc:
        raise GatewayError(
            status_code=502,
            reason_code="MCP_INVALID_RESPONSE",
            message="Ответ инструмента не соответствует строгой схеме.",
        ) from exc

    inspector = secret_inspector if secret_inspector is not None else SecretInspector()
    text_fields: list[tuple[str, str]] = []
    if parsed.title is not None:
        text_fields.append(("title", parsed.title))
    if parsed.description is not None:
        text_fields.append(("description", parsed.description))

    cleaned_fields, masked_counts = _inspect_and_mask_text_fields(
        fields=text_fields,
        block_secrets=block_secrets,
        do_mask_pii=do_mask_pii,
        allowed_pii_categories=allowed_pii_categories,
        inspector=inspector,
    )

    out = parsed.model_dump()
    for k, v in cleaned_fields.items():
        out[k] = v
    return SafeToolOutput(data=out, masked_counts=masked_counts)


def validate_and_sanitize_draft_result(
    raw: dict[str, Any],
    *,
    max_result_chars: int,
    block_secrets: bool = True,
    do_mask_pii: bool = True,
    allowed_pii_categories: frozenset[str] = frozenset({"EMAIL", "PHONE"}),
    secret_inspector: SecretInspector | None = None,
) -> SafeToolOutput:
    """Validate tickets.create_draft output against strict schema, size limit, secrets, and PII."""
    serialized = json.dumps(raw, ensure_ascii=False)
    if len(serialized) > max_result_chars:
        raise GatewayError(
            status_code=502,
            reason_code="TOOL_OUTPUT_TOO_LARGE",
            message="Ответ инструмента превышает допустимый размер.",
        )

    try:
        parsed = DraftCreateResult.model_validate(raw)
    except ValidationError as exc:
        raise GatewayError(
            status_code=502,
            reason_code="MCP_INVALID_RESPONSE",
            message="Ответ инструмента не соответствует строгой схеме.",
        ) from exc

    inspector = secret_inspector if secret_inspector is not None else SecretInspector()
    cleaned_fields, masked_counts = _inspect_and_mask_text_fields(
        fields=[("title", parsed.title), ("description", parsed.description)],
        block_secrets=block_secrets,
        do_mask_pii=do_mask_pii,
        allowed_pii_categories=allowed_pii_categories,
        inspector=inspector,
    )

    out = parsed.model_dump()
    for k, v in cleaned_fields.items():
        out[k] = v
    return SafeToolOutput(data=out, masked_counts=masked_counts)
