"""Versioned security policy models."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class ModelPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    max_response_tokens: int = Field(default=1024, ge=16, le=8192)


class RolePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allowed_models: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    can_read_audit: bool = False
    can_manage_policies: bool = False
    rate_limit_per_minute: int = Field(default=0, ge=0)


class SecurityPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    block_secrets: bool = True
    mask_pii: bool = True
    allowed_pii_categories: list[str] = Field(default_factory=lambda: ["EMAIL", "PHONE"])


class PolicyDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str
    models: dict[str, ModelPolicy]
    roles: dict[str, RolePolicy]
    security: SecurityPolicy = Field(default_factory=SecurityPolicy)
