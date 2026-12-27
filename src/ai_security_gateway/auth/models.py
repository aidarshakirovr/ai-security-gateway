"""Authenticated user and role models extracted strictly from verified JWT claims."""

from __future__ import annotations

from dataclasses import dataclass

KNOWN_APP_ROLES = frozenset({"employee", "auditor", "admin"})
KNOWN_TOOL_PERMISSIONS = frozenset({"tickets:read", "tickets:draft"})


@dataclass(frozen=True)
class AuthenticatedUser:
    subject: str
    alias: str
    roles: frozenset[str]
    tool_permissions: frozenset[str]

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_tool_permission(self, permission: str) -> bool:
        return permission in self.tool_permissions
