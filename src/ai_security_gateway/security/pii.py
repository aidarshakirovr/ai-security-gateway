"""PII detection and stateless masking for EMAIL and Russian PHONE formats."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ai_security_gateway.security.normalize import (
    AmbiguousNormalizationError,
    map_normalized_span,
    normalize_for_inspection,
)

EMAIL_PLACEHOLDER = "[EMAIL]"
PHONE_PLACEHOLDER = "[PHONE]"

# RFC-practical email pattern supporting mixed case, dots, plus tags, hyphens, and .invalid TLDs
_EMAIL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9._%+-])"
)

# Russian phone numbers: +7 or 8 followed by 10 digits with spaces, parentheses, hyphens, or dots.
# Negative lookarounds prevent matching inside longer digit strings or dates.
_RU_PHONE_PATTERN = re.compile(
    r"(?<![\d+])(?:\+7|8)"
    r"(?:[\s\-.]*\(\s*\d{3}\s*\)|[\s\-.]*\d{3})"
    r"[\s\-.]*\d{3}[\s\-.]*\d{2}[\s\-.]*\d{2}(?!\d)"
)


@dataclass(frozen=True)
class PIISpan:
    start: int
    end: int
    category: str
    placeholder: str


@dataclass(frozen=True)
class PIIMaskResult:
    masked_text: str
    counts_by_category: dict[str, int]


def _merge_spans(spans: list[PIISpan]) -> list[PIISpan]:
    """Deduplicate and merge overlapping spans deterministically."""
    if not spans:
        return []
    ordered = sorted(spans, key=lambda s: (s.start, -(s.end - s.start), s.category))
    merged: list[PIISpan] = [ordered[0]]
    for current in ordered[1:]:
        prev = merged[-1]
        if current.start < prev.end:
            if current.category != prev.category:
                raise AmbiguousNormalizationError(
                    "Overlapping PII detections of conflicting categories"
                )
            merged[-1] = PIISpan(
                start=prev.start,
                end=max(prev.end, current.end),
                category=prev.category,
                placeholder=prev.placeholder,
            )
        else:
            merged.append(current)
    return merged


def mask_pii(
    text: str,
    *,
    allowed_categories: frozenset[str] = frozenset({"EMAIL", "PHONE"}),
) -> PIIMaskResult:
    """Detect and replace EMAIL and Russian PHONE values with placeholders.

    Stateless: retains no mapping between placeholders and original values.
    """
    norm = normalize_for_inspection(text)
    raw_spans: list[PIISpan] = []

    if "EMAIL" in allowed_categories:
        for match in _EMAIL_PATTERN.finditer(norm.normalized):
            orig_start, orig_end = map_normalized_span(norm, match.start(), match.end())
            raw_spans.append(
                PIISpan(
                    start=orig_start,
                    end=orig_end,
                    category="EMAIL",
                    placeholder=EMAIL_PLACEHOLDER,
                )
            )

    if "PHONE" in allowed_categories:
        for match in _RU_PHONE_PATTERN.finditer(norm.normalized):
            digits = [c for c in match.group(0) if c.isdigit()]
            if len(digits) != 11 or digits[0] not in ("7", "8"):
                continue
            orig_start, orig_end = map_normalized_span(norm, match.start(), match.end())
            raw_spans.append(
                PIISpan(
                    start=orig_start,
                    end=orig_end,
                    category="PHONE",
                    placeholder=PHONE_PLACEHOLDER,
                )
            )

    merged = _merge_spans(raw_spans)
    if not merged:
        return PIIMaskResult(masked_text=text, counts_by_category={})

    parts: list[str] = []
    counts: dict[str, int] = {}
    cursor = 0
    for span in merged:
        parts.append(text[cursor : span.start])
        parts.append(span.placeholder)
        counts[span.category] = counts.get(span.category, 0) + 1
        cursor = span.end
    parts.append(text[cursor:])

    return PIIMaskResult(masked_text="".join(parts), counts_by_category=counts)
