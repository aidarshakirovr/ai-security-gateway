"""Output validation and inspection: treats model output as untrusted data."""

from __future__ import annotations

from dataclasses import dataclass

from ai_security_gateway.adapters.base import AdapterResponse
from ai_security_gateway.errors import GatewayError
from ai_security_gateway.security.normalize import AmbiguousNormalizationError
from ai_security_gateway.security.pii import mask_pii
from ai_security_gateway.security.secrets import (
    SecretInspector,
    SecretInspectorError,
)

ALLOWED_FINISH_REASONS: frozenset[str] = frozenset({"stop", "length"})


@dataclass(frozen=True)
class SafeOutputResult:
    content: str
    finish_reason: str
    masked_counts: dict[str, int]


def validate_and_sanitize_output(
    resp: object,
    *,
    expected_model_alias: str,
    max_response_chars: int,
    block_secrets: bool = True,
    do_mask_pii: bool = True,
    allowed_pii_categories: frozenset[str] = frozenset({"EMAIL", "PHONE"}),
    secret_inspector: SecretInspector | None = None,
) -> SafeOutputResult:
    """Validate structure/size, strip provider fields, block secrets, and mask PII in output."""
    if not isinstance(resp, AdapterResponse):
        raise GatewayError(
            status_code=502,
            reason_code="INVALID_MODEL_RESPONSE",
            message="Ответ модели не соответствует допустимому формату.",
        )

    if not isinstance(resp.content, str) or not isinstance(resp.model_alias, str):
        raise GatewayError(
            status_code=502,
            reason_code="INVALID_MODEL_RESPONSE",
            message="Ответ модели содержит недопустимые типы полей.",
        )

    if resp.model_alias != expected_model_alias:
        raise GatewayError(
            status_code=502,
            reason_code="INVALID_MODEL_RESPONSE",
            message="Ответ получен от неожиданной модели и отклонён шлюзом.",
        )

    if resp.finish_reason not in ALLOWED_FINISH_REASONS:
        raise GatewayError(
            status_code=502,
            reason_code="INVALID_MODEL_RESPONSE",
            message="Ответ модели имеет недопустимый статус завершения.",
        )

    if len(resp.content) > max_response_chars:
        raise GatewayError(
            status_code=502,
            reason_code="RESPONSE_TOO_LARGE",
            message="Ответ модели превысил допустимый размер.",
        )

    inspector = secret_inspector if secret_inspector is not None else SecretInspector()

    # 1. Inspect output for secrets BEFORE any masking; hide entire response on hit
    if block_secrets:
        try:
            hits = inspector.detect(resp.content)
        except SecretInspectorError as exc:
            raise GatewayError(
                status_code=503,
                reason_code="OUTPUT_INSPECTOR_UNAVAILABLE",
                message="Проверка ответа модели временно недоступна. Выдача остановлена.",
            ) from exc
        except Exception as exc:
            raise GatewayError(
                status_code=503,
                reason_code="OUTPUT_INSPECTOR_UNAVAILABLE",
                message="Сбой проверки ответа модели. Выдача остановлена.",
            ) from exc

        if hits:
            raise GatewayError(
                status_code=403,
                reason_code="OUTPUT_BLOCKED",
                secret_matches_count=len(hits),
                message=(
                    "Ответ модели заблокирован политикой безопасности: "
                    "обнаружены потенциально конфиденциальные данные."
                ),
            )

    # 2. Mask PII (email, phone) in model output
    masked_counts: dict[str, int] = {}
    safe_text = resp.content
    if do_mask_pii:
        try:
            pii_res = mask_pii(safe_text, allowed_categories=allowed_pii_categories)
        except AmbiguousNormalizationError as exc:
            raise GatewayError(
                status_code=403,
                reason_code="OUTPUT_BLOCKED",
                message=(
                    "Ответ модели заблокирован: не удалось однозначно обезличить "
                    "персональные данные."
                ),
            ) from exc
        except Exception as exc:
            raise GatewayError(
                status_code=503,
                reason_code="OUTPUT_INSPECTOR_UNAVAILABLE",
                message="Сбой проверки персональных данных в ответе. Выдача остановлена.",
            ) from exc
        safe_text = pii_res.masked_text
        masked_counts = dict(pii_res.counts_by_category)

    # 3. Secondary verification pass on final output text
    if block_secrets and inspector.detect(safe_text):
        raise GatewayError(
            status_code=403,
            reason_code="OUTPUT_BLOCKED",
            message="Ответ модели заблокирован при повторной проверке безопасности.",
        )
    if do_mask_pii:
        recheck = mask_pii(safe_text, allowed_categories=allowed_pii_categories)
        if recheck.counts_by_category:
            raise GatewayError(
                status_code=403,
                reason_code="OUTPUT_BLOCKED",
                message="Ответ модели заблокирован: после обезличивания остались ПДн.",
            )

    return SafeOutputResult(
        content=safe_text,
        finish_reason=resp.finish_reason,
        masked_counts=masked_counts,
    )
