"""Shared cryptographic JWKS and token-minting fixtures for deterministic tests."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from ai_security_gateway.auth.jwks import JWKSVerifier

TEST_ISSUER = "http://127.0.0.1:28080/realms/ai-gateway"
TEST_AUDIENCE = "ai-gateway-api"
TEST_JWKS_URL = "http://keycloak.test/realms/ai-gateway/protocol/openid-connect/certs"
TEST_KID = "test-rsa-key-1"


@dataclass
class TokenFactory:
    private_key: rsa.RSAPrivateKey
    jwks_payload: dict[str, Any]
    kid: str = TEST_KID
    issuer: str = TEST_ISSUER
    audience: str = TEST_AUDIENCE

    def make_verifier(self, *, fail_jwks: bool = False) -> JWKSVerifier:
        def handler(request: httpx.Request) -> httpx.Response:
            if fail_jwks:
                return httpx.Response(status_code=503, json={"error": "jwks down"})
            return httpx.Response(status_code=200, json=self.jwks_payload)

        return JWKSVerifier(
            jwks_url=TEST_JWKS_URL,
            issuer=self.issuer,
            audience=self.audience,
            allowed_algorithms=("RS256",),
            cache_ttl_seconds=300,
            transport=httpx.MockTransport(handler),
        )

    def mint_token(
        self,
        *,
        sub: str = "user-emp-1",
        username: str = "demo-employee",
        roles: list[str] | None = None,
        aud: str | list[str] | None = None,
        iss: str | None = None,
        exp_offset: int = 300,
        nbf_offset: int | None = None,
        typ: str = "Bearer",
        extra_claims: dict[str, Any] | None = None,
    ) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "sub": sub,
            "preferred_username": username,
            "iss": iss or self.issuer,
            "aud": aud if aud is not None else self.audience,
            "iat": now,
            "exp": now + exp_offset,
            "typ": typ,
            "realm_access": {"roles": roles if roles is not None else ["employee"]},
        }
        if nbf_offset is not None:
            claims["nbf"] = now + nbf_offset
        if extra_claims:
            claims.update(extra_claims)

        return jwt.encode(
            claims,
            self.private_key,
            algorithm="RS256",
            headers={"kid": self.kid},
        )


@pytest.fixture(scope="session")
def token_factory() -> TokenFactory:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk["kid"] = TEST_KID
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    return TokenFactory(private_key=private_key, jwks_payload={"keys": [public_jwk]})
