"""Policy loader and authorization evaluator."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from ai_security_gateway.policy.models import PolicyDocument


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason_code: str
    policy_version: str
    rate_limit_per_minute: int = 0
    max_response_tokens: int = 1024


class PolicyEngine:
    """Evaluates RBAC, model alias access, and tool permissions from a versioned policy."""

    def __init__(self, document: PolicyDocument | None = None) -> None:
        self._document = document

    @classmethod
    def from_yaml_file(cls, path: Path) -> PolicyEngine:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        doc = PolicyDocument.model_validate(raw)
        return cls(doc)

    def update_document(self, document: PolicyDocument) -> None:
        """Atomically replace the loaded policy document (used for policy updates/tests)."""
        self._document = document

    @property
    def is_loaded(self) -> bool:
        return self._document is not None

    @property
    def version(self) -> str:
        return self._document.version if self._document is not None else "unloaded"

    @property
    def document(self) -> PolicyDocument:
        if self._document is None:
            raise RuntimeError("Policy document is not loaded")
        return self._document

    def evaluate_chat_access(self, roles: frozenset[str], model_alias: str) -> PolicyDecision:
        if self._document is None:
            return PolicyDecision(
                allowed=False,
                reason_code="POLICY_UNAVAILABLE",
                policy_version="unloaded",
            )

        model_cfg = self._document.models.get(model_alias)
        if model_cfg is None or not model_cfg.enabled:
            return PolicyDecision(
                allowed=False,
                reason_code="MODEL_NOT_ALLOWED",
                policy_version=self._document.version,
            )

        # Evaluate only known roles from verified token claims.
        # Note: admin and auditor do NOT grant chat access by themselves.
        best_limit = 0
        allowed_by_role = False
        for role_name in roles:
            role_cfg = self._document.roles.get(role_name)
            if role_cfg is None:
                continue
            if model_alias in role_cfg.allowed_models:
                allowed_by_role = True
                best_limit = max(best_limit, role_cfg.rate_limit_per_minute)

        if not allowed_by_role:
            return PolicyDecision(
                allowed=False,
                reason_code="ROLE_MODEL_FORBIDDEN",
                policy_version=self._document.version,
            )

        return PolicyDecision(
            allowed=True,
            reason_code="ALLOWED",
            policy_version=self._document.version,
            rate_limit_per_minute=best_limit,
            max_response_tokens=model_cfg.max_response_tokens,
        )

    def evaluate_tool_access(
        self,
        *,
        roles: frozenset[str],
        tool_permissions: frozenset[str],
        tool_name: str,
        required_permission: str,
    ) -> PolicyDecision:
        """Require BOTH a policy role granting tool_name AND the specific JWT tool permission."""
        if self._document is None:
            return PolicyDecision(
                allowed=False,
                reason_code="POLICY_UNAVAILABLE",
                policy_version="unloaded",
            )

        allowed_by_role = False
        for role_name in roles:
            role_cfg = self._document.roles.get(role_name)
            if role_cfg is None:
                continue
            if tool_name in role_cfg.allowed_tools:
                allowed_by_role = True
                break

        if not allowed_by_role:
            return PolicyDecision(
                allowed=False,
                reason_code="TOOL_ROLE_FORBIDDEN",
                policy_version=self._document.version,
            )

        if required_permission not in tool_permissions:
            return PolicyDecision(
                allowed=False,
                reason_code="TOOL_PERMISSION_MISSING",
                policy_version=self._document.version,
            )

        return PolicyDecision(
            allowed=True,
            reason_code="ALLOWED",
            policy_version=self._document.version,
        )

    def can_read_audit(self, roles: frozenset[str]) -> bool:
        if self._document is None:
            return False
        return any(
            (cfg := self._document.roles.get(r)) is not None and cfg.can_read_audit
            for r in roles
        )

    def can_manage_policies(self, roles: frozenset[str]) -> bool:
        if self._document is None:
            return False
        return any(
            (cfg := self._document.roles.get(r)) is not None and cfg.can_manage_policies
            for r in roles
        )

    def has_tool_permission(self, permissions: frozenset[str], required_permission: str) -> bool:
        if self._document is None:
            return False
        return required_permission in permissions
