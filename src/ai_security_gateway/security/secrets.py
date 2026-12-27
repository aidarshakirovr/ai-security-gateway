"""Secret detection rules (never stores or logs matched secret values)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ai_security_gateway.security.normalize import normalize_for_inspection


@dataclass(frozen=True)
class SecretMatch:
    rule_id: str
    category: str


_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "SEC-PRIVKEY-001",
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED)?\s*PRIVATE\s+KEY-----",
            re.IGNORECASE,
        ),
    ),
    (
        "SEC-BEARER-001",
        "AUTH_HEADER_TOKEN",
        re.compile(
            r"(?:authorization\s*[:=]\s*)?bearer\s+[A-Za-z0-9\-._~+/]{16,}=*",
            re.IGNORECASE,
        ),
    ),
    (
        "SEC-APIKEY-ASSIGN-001",
        "API_KEY_ASSIGNMENT",
        re.compile(
            r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?token|client[_-]?secret)"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}['\"]?",
            re.IGNORECASE,
        ),
    ),
    (
        "SEC-TOKEN-PREFIX-001",
        "KNOWN_SECRET_PREFIX",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
        ),
    ),
)


def detect_secrets(text: str) -> tuple[SecretMatch, ...]:
    """Return matched secret rule metadata only (never matched substrings or hashes)."""
    norm = normalize_for_inspection(text)
    found: list[SecretMatch] = []
    for rule_id, category, pattern in _SECRET_RULES:
        if pattern.search(norm.normalized) is not None:
            found.append(SecretMatch(rule_id=rule_id, category=category))
    return tuple(found)
