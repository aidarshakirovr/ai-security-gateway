"""Secret detection rules and fail-closed inspector (never stores matched values or hashes)."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from ai_security_gateway.security.normalize import normalize_for_inspection

RULESET_VERSION = "sec-1.0.0"


class SecretInspectorError(Exception):
    """Base error for fail-closed secret inspection failures."""


class SecretRulesNotLoadedError(SecretInspectorError):
    """Raised when secret detection rules failed to load or are empty."""


class SecretInspectionTimeoutError(SecretInspectorError):
    """Raised when secret inspection exceeds its configured time budget."""


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    category: str
    user_label_ru: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class SecretMatch:
    """Rule metadata only. Never stores matched text, prefix, suffix, or hash."""

    rule_id: str
    category: str
    user_label_ru: str


DEFAULT_SECRET_RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SEC-PRIVKEY-001",
        category="PRIVATE_KEY",
        user_label_ru="закрытый криптографический ключ",
        pattern=re.compile(
            r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED)?\s*PRIVATE\s+KEY-----",
            re.IGNORECASE,
        ),
    ),
    SecretRule(
        rule_id="SEC-BEARER-001",
        category="AUTH_HEADER_TOKEN",
        user_label_ru="токен заголовка авторизации",
        pattern=re.compile(
            r"(?:authorization\s*[:=]\s*)?(?:bearer|basic)\s+[A-Za-z0-9\-._~+/]{16,}=*",
            re.IGNORECASE,
        ),
    ),
    SecretRule(
        rule_id="SEC-APIKEY-ASSIGN-001",
        category="API_KEY_ASSIGNMENT",
        user_label_ru="API-ключ или секрет доступа",
        pattern=re.compile(
            r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?token"
            r"|client[_-]?secret|auth[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{12,}['\"]?",
            re.IGNORECASE,
        ),
    ),
    SecretRule(
        rule_id="SEC-TOKEN-PREFIX-001",
        category="KNOWN_SECRET_PREFIX",
        user_label_ru="ключ доступа или служебный токен",
        pattern=re.compile(
            r"\b(?:sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"
        ),
    ),
)


class SecretInspector:
    """Versioned, fail-closed secret detector with timeout and cross-boundary scanning."""

    def __init__(
        self,
        *,
        rules: tuple[SecretRule, ...] | None = DEFAULT_SECRET_RULES,
        rules_version: str = RULESET_VERSION,
        timeout_seconds: float = 2.0,
        pre_check_hook: Callable[[], None] | None = None,
    ) -> None:
        self._rules = rules
        self._rules_version = rules_version
        self._timeout_seconds = timeout_seconds
        self._pre_check_hook = pre_check_hook

    @property
    def rules_version(self) -> str:
        return self._rules_version

    @property
    def is_ready(self) -> bool:
        return bool(self._rules)

    def _ensure_ready(self) -> tuple[SecretRule, ...]:
        if not self._rules:
            raise SecretRulesNotLoadedError("Secret detection rules are not loaded")
        return self._rules

    def detect(self, text: str) -> tuple[SecretMatch, ...]:
        """Return matched rule metadata only (never matched substrings, slices, or hashes)."""
        rules = self._ensure_ready()
        deadline = time.monotonic() + self._timeout_seconds

        if self._pre_check_hook is not None:
            self._pre_check_hook()

        if time.monotonic() > deadline:
            raise SecretInspectionTimeoutError("Secret inspection exceeded time budget")

        norm = normalize_for_inspection(text)
        found: list[SecretMatch] = []
        for rule in rules:
            if time.monotonic() > deadline:
                raise SecretInspectionTimeoutError("Secret inspection exceeded time budget")
            if rule.pattern.search(norm.normalized) is not None:
                found.append(
                    SecretMatch(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        user_label_ru=rule.user_label_ru,
                    )
                )
        return tuple(found)

    def detect_across_messages(
        self,
        messages: Sequence[tuple[str, str]],
    ) -> tuple[SecretMatch, ...]:
        """Inspect single messages and cross-message boundaries for split secrets."""
        self._ensure_ready()
        contents = [content for _role, content in messages]

        # 1. Individual messages
        for content in contents:
            hits = self.detect(content)
            if hits:
                return hits

        # 2. Adjacent pairs (direct join, space join, newline join) to catch split secrets
        for idx in range(len(contents) - 1):
            for sep in ("", " ", "\n"):
                combined = f"{contents[idx]}{sep}{contents[idx + 1]}"
                hits = self.detect(combined)
                if hits:
                    return hits

        # 3. Adjacent triples (direct join) for multi-part split tokens
        for idx in range(len(contents) - 2):
            combined = f"{contents[idx]}{contents[idx + 1]}{contents[idx + 2]}"
            hits = self.detect(combined)
            if hits:
                return hits

        return ()


_DEFAULT_INSPECTOR = SecretInspector()


def detect_secrets(text: str) -> tuple[SecretMatch, ...]:
    """Convenience wrapper using default secret ruleset."""
    return _DEFAULT_INSPECTOR.detect(text)
