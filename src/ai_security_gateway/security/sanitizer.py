"""Dialog sanitizer: blocks secrets, masks PII, builds a clean request, and re-verifies."""

from __future__ import annotations

from dataclasses import dataclass

from ai_security_gateway.adapters.base import AdapterRequest, ChatMessagePayload
from ai_security_gateway.errors import GatewayError
from ai_security_gateway.security.normalize import AmbiguousNormalizationError
from ai_security_gateway.security.pii import mask_pii
from ai_security_gateway.security.secrets import detect_secrets


@dataclass(frozen=True)
class SanitizationResult:
    clean_request: AdapterRequest
    masked_counts: dict[str, int]


def sanitize_chat_request(
    *,
    request_id: str,
    model_alias: str,
    system_prompt: str,
    messages: list[tuple[str, str]],
    max_tokens: int,
    block_secrets: bool = True,
    do_mask_pii: bool = True,
    allowed_pii_categories: frozenset[str] = frozenset({"EMAIL", "PHONE"}),
) -> SanitizationResult:
    """Inspect all messages, block on secret, mask PII, construct clean object, and re-verify."""
    # Priority 1: Secret detection across all messages BEFORE any masking
    if block_secrets:
        for _role, content in messages:
            secret_hits = detect_secrets(content)
            if secret_hits:
                raise GatewayError(
                    status_code=403,
                    reason_code="SECRET_DETECTED",
                    message=(
                        "Запрос заблокирован: обнаружен возможный секрет или ключ доступа. "
                        "Удалите конфиденциальные данные и повторите попытку."
                    ),
                )

    # Priority 2: PII masking with ambiguity rejection
    total_masked: dict[str, int] = {}
    cleaned_messages: list[ChatMessagePayload] = [
        ChatMessagePayload(role="system", content=system_prompt)
    ]

    for role, content in messages:
        if do_mask_pii:
            try:
                res = mask_pii(content, allowed_categories=allowed_pii_categories)
            except AmbiguousNormalizationError as exc:
                raise GatewayError(
                    status_code=403,
                    reason_code="AMBIGUOUS_PII_MASKING",
                    message=(
                        "Запрос заблокирован: не удалось однозначно обезличить "
                        "персональные данные в тексте."
                    ),
                ) from exc
            for cat, cnt in res.counts_by_category.items():
                total_masked[cat] = total_masked.get(cat, 0) + cnt
            cleaned_messages.append(ChatMessagePayload(role=role, content=res.masked_text))
        else:
            cleaned_messages.append(ChatMessagePayload(role=role, content=content))

    # Build a brand-new AdapterRequest containing strictly allow-listed fields
    clean_request = AdapterRequest(
        request_id=request_id,
        model_alias=model_alias,
        messages=tuple(cleaned_messages),
        max_tokens=max_tokens,
    )

    # Secondary verification pass on the freshly created clean object
    for msg in clean_request.messages[1:]:
        if block_secrets and detect_secrets(msg.content):
            raise GatewayError(
                status_code=403,
                reason_code="SANITIZATION_VERIFICATION_FAILED",
                message="Запрос заблокирован при повторной проверке очищенного текста.",
            )
        if do_mask_pii:
            recheck = mask_pii(msg.content, allowed_categories=allowed_pii_categories)
            if recheck.counts_by_category:
                raise GatewayError(
                    status_code=403,
                    reason_code="SANITIZATION_VERIFICATION_FAILED",
                    message=(
                        "Запрос заблокирован: после обезличивания остались "
                        "незамаскированные данные."
                    ),
                )

    return SanitizationResult(clean_request=clean_request, masked_counts=total_masked)
