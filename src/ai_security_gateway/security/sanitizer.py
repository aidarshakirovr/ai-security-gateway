"""Dialog sanitizer: blocks secrets, checks boundaries, masks PII, builds clean request."""

from __future__ import annotations

from dataclasses import dataclass

from ai_security_gateway.adapters.base import AdapterRequest, ChatMessagePayload
from ai_security_gateway.errors import GatewayError
from ai_security_gateway.security.normalize import AmbiguousNormalizationError
from ai_security_gateway.security.pii import mask_pii
from ai_security_gateway.security.secrets import (
    SecretInspectionTimeoutError,
    SecretInspector,
    SecretInspectorError,
    SecretRulesNotLoadedError,
)


@dataclass(frozen=True)
class SanitizationResult:
    clean_request: AdapterRequest
    masked_counts: dict[str, int]
    rules_version: str


def _has_cross_boundary_pii(
    messages: list[tuple[str, str]],
    allowed_pii_categories: frozenset[str],
) -> bool:
    """Detect synthetic PII split across adjacent message boundaries."""
    contents = [content for _role, content in messages]
    if len(contents) < 2:
        return False

    individual_counts: list[int] = []
    for content in contents:
        res = mask_pii(content, allowed_categories=allowed_pii_categories)
        individual_counts.append(sum(res.counts_by_category.values()))

    for idx in range(len(contents) - 1):
        combined = f"{contents[idx]}{contents[idx + 1]}"
        combined_res = mask_pii(combined, allowed_categories=allowed_pii_categories)
        combined_total = sum(combined_res.counts_by_category.values())
        if combined_total > individual_counts[idx] + individual_counts[idx + 1]:
            return True
    return False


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
    secret_inspector: SecretInspector | None = None,
) -> SanitizationResult:
    """Inspect all messages, block on secret or boundary ambiguity, mask PII, and re-verify."""
    inspector = secret_inspector if secret_inspector is not None else SecretInspector()

    # Priority 1: Secret detection across all messages and boundaries BEFORE any masking
    if block_secrets:
        try:
            secret_hits = inspector.detect_across_messages(messages)
        except SecretRulesNotLoadedError as exc:
            raise GatewayError(
                status_code=503,
                reason_code="SECURITY_INSPECTOR_UNAVAILABLE",
                message=(
                    "Проверка безопасности временно недоступна: правила не загружены. "
                    "Обработка запроса остановлена."
                ),
            ) from exc
        except SecretInspectionTimeoutError as exc:
            raise GatewayError(
                status_code=503,
                reason_code="SECURITY_INSPECTION_TIMEOUT",
                message=(
                    "Проверка безопасности превысила допустимое время. "
                    "Обработка запроса остановлена."
                ),
            ) from exc
        except SecretInspectorError as exc:
            raise GatewayError(
                status_code=503,
                reason_code="SECURITY_INSPECTOR_ERROR",
                message="Сбой анализатора безопасности на входе. Обработка запроса остановлена.",
            ) from exc
        except Exception as exc:
            raise GatewayError(
                status_code=503,
                reason_code="SECURITY_INSPECTOR_ERROR",
                message="Сбой анализатора безопасности на входе. Обработка запроса остановлена.",
            ) from exc

        if secret_hits:
            primary = secret_hits[0]
            raise GatewayError(
                status_code=403,
                reason_code="SECRET_DETECTED",
                secret_matches_count=len(secret_hits),
                message=(
                    f"Запрос заблокирован: обнаружен возможный секрет "
                    f"(категория: {primary.user_label_ru}). "
                    "Удалите конфиденциальные данные из диалога и повторите попытку."
                ),
            )

    # Priority 2: Reject PII split across message boundaries (cannot be replaced cleanly)
    if do_mask_pii:
        try:
            if _has_cross_boundary_pii(messages, allowed_pii_categories):
                raise GatewayError(
                    status_code=403,
                    reason_code="AMBIGUOUS_BOUNDARY_DETECTED",
                    message=(
                        "Запрос заблокирован: обнаружены персональные данные, разделённые "
                        "между соседними сообщениями. Удалите их и повторите попытку."
                    ),
                )
        except GatewayError:
            raise
        except AmbiguousNormalizationError as exc:
            raise GatewayError(
                status_code=403,
                reason_code="AMBIGUOUS_PII_MASKING",
                message=(
                    "Запрос заблокирован: не удалось однозначно обезличить "
                    "персональные данные в тексте."
                ),
            ) from exc
        except Exception as exc:
            raise GatewayError(
                status_code=503,
                reason_code="SECURITY_INSPECTOR_ERROR",
                message="Сбой анализатора персональных данных. Обработка запроса остановлена.",
            ) from exc

    # Priority 3: Per-message PII masking with ambiguity rejection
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
            except Exception as exc:
                raise GatewayError(
                    status_code=503,
                    reason_code="SECURITY_INSPECTOR_ERROR",
                    message="Сбой анализатора персональных данных. Обработка запроса остановлена.",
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
    clean_pairs = [(m.role, m.content) for m in clean_request.messages[1:]]
    if block_secrets and inspector.detect_across_messages(clean_pairs):
        raise GatewayError(
            status_code=403,
            reason_code="SANITIZATION_VERIFICATION_FAILED",
            message="Запрос заблокирован при повторной проверке очищенного текста.",
        )
    if do_mask_pii:
        for _role, clean_text in clean_pairs:
            recheck = mask_pii(clean_text, allowed_categories=allowed_pii_categories)
            if recheck.counts_by_category:
                raise GatewayError(
                    status_code=403,
                    reason_code="SANITIZATION_VERIFICATION_FAILED",
                    message=(
                        "Запрос заблокирован: после обезличивания остались "
                        "незамаскированные данные."
                    ),
                )

    return SanitizationResult(
        clean_request=clean_request,
        masked_counts=total_masked,
        rules_version=inspector.rules_version,
    )
