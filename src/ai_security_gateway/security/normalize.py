"""Unicode normalization with exact character span mapping and ambiguity detection."""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass

_INVISIBLE_CHARS = frozenset({
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
    "\u00ad",  # SOFT HYPHEN
    "\u2060",  # WORD JOINER
})

_UNICODE_DASHES = frozenset({
    "\u2010",  # HYPHEN
    "\u2011",  # NON-BREAKING HYPHEN
    "\u2012",  # FIGURE DASH
    "\u2013",  # EN DASH
    "\u2014",  # EM DASH
    "\u2015",  # HORIZONTAL BAR
    "\u2212",  # MINUS SIGN
})

_UNICODE_SPACES = frozenset({
    "\u00a0",  # NO-BREAK SPACE
    "\u2002",  # EN SPACE
    "\u2003",  # EM SPACE
    "\u2009",  # THIN SPACE
    "\u202f",  # NARROW NO-BREAK SPACE
})


class AmbiguousNormalizationError(Exception):
    """Raised when a match span in normalized text cannot be mapped unambiguously to input."""


@dataclass(frozen=True)
class NormalizedText:
    original: str
    normalized: str
    # For each index i in normalized, orig_ranges[i] = (orig_start, orig_end) in original.
    orig_ranges: tuple[tuple[int, int], ...]
    had_invisible_chars: bool


def normalize_for_inspection(text: str) -> NormalizedText:
    """Normalize text with NFKC, dash/space unification, and invisible-char removal.

    Preserves exact origin index ranges so detections can be verified against original text.
    """
    out_chars: list[str] = []
    ranges: list[tuple[int, int]] = []
    had_invisible = False

    for idx, ch in enumerate(text):
        if ch in _INVISIBLE_CHARS:
            had_invisible = True
            continue
        if ch in _UNICODE_DASHES:
            out_chars.append("-")
            ranges.append((idx, idx + 1))
            continue
        if ch in _UNICODE_SPACES:
            out_chars.append(" ")
            ranges.append((idx, idx + 1))
            continue

        expanded = unicodedata.normalize("NFKC", ch)
        for sub_ch in expanded:
            if sub_ch in _INVISIBLE_CHARS:
                had_invisible = True
                continue
            if sub_ch in _UNICODE_DASHES:
                sub_ch = "-"
            elif sub_ch in _UNICODE_SPACES:
                sub_ch = " "
            out_chars.append(sub_ch)
            ranges.append((idx, idx + 1))

    return NormalizedText(
        original=text,
        normalized="".join(out_chars),
        orig_ranges=tuple(ranges),
        had_invisible_chars=had_invisible,
    )


def map_normalized_span(
    norm: NormalizedText,
    norm_start: int,
    norm_end: int,
) -> tuple[int, int]:
    """Map [norm_start, norm_end) back to original text indices, rejecting ambiguous spans."""
    if norm_start < 0 or norm_end <= norm_start or norm_end > len(norm.orig_ranges):
        raise AmbiguousNormalizationError("Span out of bounds")

    orig_start = norm.orig_ranges[norm_start][0]
    orig_end = norm.orig_ranges[norm_end - 1][1]

    # Reject if start splits inside a multi-character NFKC expansion of one original char
    if norm_start > 0 and norm.orig_ranges[norm_start - 1] == norm.orig_ranges[norm_start]:
        raise AmbiguousNormalizationError("Match start splits a single Unicode code point")

    # Reject if end splits inside a multi-character NFKC expansion of one original char
    if norm_end < len(norm.orig_ranges) and (
        norm.orig_ranges[norm_end - 1] == norm.orig_ranges[norm_end]
    ):
        raise AmbiguousNormalizationError("Match end splits a single Unicode code point")

    # Verify round-trip consistency: normalizing the mapped original slice must match exactly
    mapped_slice = norm.original[orig_start:orig_end]
    re_norm = normalize_for_inspection(mapped_slice).normalized
    expected = norm.normalized[norm_start:norm_end]
    if re_norm != expected:
        raise AmbiguousNormalizationError("Mapped slice failed normalization consistency check")

    return orig_start, orig_end
