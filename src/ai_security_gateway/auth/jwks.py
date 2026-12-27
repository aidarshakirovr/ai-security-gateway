"""JWKS-backed JWT access token verifier with strict claim checks and fail-closed behavior."""

from __future__ import annotations

import time
from typing import Any

import httpx
import jwt
from jwt import InvalidTokenError, PyJWK

from ai_security_gateway.auth.models import (
    KNOWN_APP_ROLES,
    KNOWN_TOOL_PERMISSIONS,
    AuthenticatedUser,
)
from ai_security_gateway.errors import GatewayError


class JWKSUnavailableError(GatewayError):
    def __init__(self) -> None:
        super().__init__(
            status_code=503,
            reason_code="AUTH_JWKS_UNAVAILABLE",
            message="Сервис проверки подписи токенов временно недоступен.",
        )


class TokenValidationError(GatewayError):
    def __init__(self, reason_code: str = "AUTH_INVALID_TOKEN") -> None:
        super().__init__(
            status_code=401,
            reason_code=reason_code,
            message="Токен доступа отсутствует, недействителен или истёк.",
        )


class JWKSVerifier:
    """Fetches and caches JWKS keys and verifies OIDC access tokens (never ID tokens)."""

    def __init__(
        self,
        *,
        jwks_url: str,
        issuer: str,
        audience: str,
        allowed_algorithms: tuple[str, ...] = ("RS256",),
        cache_ttl_seconds: int = 300,
        http_timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._jwks_url = jwks_url
        self._issuer = issuer
        self._audience = audience
        self._allowed_algorithms = list(allowed_algorithms)
        self._cache_ttl = cache_ttl_seconds
        self._timeout = httpx.Timeout(http_timeout_seconds)
        self._transport = transport
        self._keys_by_kid: dict[str, PyJWK] = {}
        self._cache_expires_at: float = 0.0

    async def _refresh_jwks(self) -> None:
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
            ) as client:
                resp = await client.get(self._jwks_url)
            if resp.status_code != 200:
                raise JWKSUnavailableError()
            payload = resp.json()
            keys = payload.get("keys")
            if not isinstance(keys, list) or not keys:
                raise JWKSUnavailableError()
            parsed: dict[str, PyJWK] = {}
            for key_data in keys:
                if not isinstance(key_data, dict) or not key_data.get("kid"):
                    continue
                if key_data.get("use") not in (None, "sig"):
                    continue
                key_alg = key_data.get("alg")
                if key_alg is not None and key_alg not in self._allowed_algorithms:
                    continue
                parsed[str(key_data["kid"])] = PyJWK.from_dict(key_data)
            if not parsed:
                raise JWKSUnavailableError()
            self._keys_by_kid = parsed
            self._cache_expires_at = time.monotonic() + self._cache_ttl
        except JWKSUnavailableError:
            raise
        except Exception as exc:
            raise JWKSUnavailableError() from exc

    async def health_check(self) -> bool:
        try:
            if time.monotonic() >= self._cache_expires_at or not self._keys_by_kid:
                await self._refresh_jwks()
            return bool(self._keys_by_kid)
        except JWKSUnavailableError:
            return False

    async def _get_signing_key(self, kid: str) -> PyJWK:
        now = time.monotonic()
        if now >= self._cache_expires_at or kid not in self._keys_by_kid:
            await self._refresh_jwks()
        key = self._keys_by_kid.get(kid)
        if key is None:
            raise TokenValidationError("AUTH_UNKNOWN_KID")
        return key

    async def verify_access_token(self, token: str) -> AuthenticatedUser:
        if not token or token.count(".") != 2:
            raise TokenValidationError("AUTH_MALFORMED_TOKEN")

        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise TokenValidationError("AUTH_MALFORMED_TOKEN") from exc

        alg = header.get("alg")
        kid = header.get("kid")
        if not isinstance(alg, str) or alg not in self._allowed_algorithms:
            raise TokenValidationError("AUTH_DISALLOWED_ALGORITHM")
        if not isinstance(kid, str) or not kid:
            raise TokenValidationError("AUTH_MISSING_KID")

        signing_key = await self._get_signing_key(kid)

        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key=signing_key.key,
                algorithms=self._allowed_algorithms,
                audience=self._audience,
                issuer=self._issuer,
                options={
                    "require": ["exp", "iss", "aud", "sub"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except jwt.ExpiredSignatureError as exc:
            raise TokenValidationError("AUTH_TOKEN_EXPIRED") from exc
        except jwt.ImmatureSignatureError as exc:
            raise TokenValidationError("AUTH_TOKEN_NOT_YET_VALID") from exc
        except jwt.InvalidAudienceError as exc:
            raise TokenValidationError("AUTH_INVALID_AUDIENCE") from exc
        except jwt.InvalidIssuerError as exc:
            raise TokenValidationError("AUTH_INVALID_ISSUER") from exc
        except InvalidTokenError as exc:
            raise TokenValidationError("AUTH_INVALID_TOKEN") from exc

        # Explicitly reject OIDC ID tokens used as API bearer tokens
        claim_typ = str(claims.get("typ", "")).upper()
        if claim_typ == "ID" or (claim_typ != "BEARER" and "nonce" in claims):
            raise TokenValidationError("AUTH_ID_TOKEN_REJECTED")

        subject = str(claims["sub"])
        alias = str(claims.get("preferred_username") or subject)

        raw_roles: set[str] = set()
        realm_access = claims.get("realm_access")
        if isinstance(realm_access, dict):
            r_roles = realm_access.get("roles")
            if isinstance(r_roles, list):
                raw_roles.update(str(r) for r in r_roles)

        resource_access = claims.get("resource_access")
        if isinstance(resource_access, dict):
            api_access = resource_access.get(self._audience)
            if isinstance(api_access, dict):
                c_roles = api_access.get("roles")
                if isinstance(c_roles, list):
                    raw_roles.update(str(r) for r in c_roles)

        app_roles = frozenset(r for r in raw_roles if r in KNOWN_APP_ROLES)
        tool_perms = frozenset(r for r in raw_roles if r in KNOWN_TOOL_PERMISSIONS)

        return AuthenticatedUser(
            subject=subject,
            alias=alias,
            roles=app_roles,
            tool_permissions=tool_perms,
        )
