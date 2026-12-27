"""OIDC Authorization Code + PKCE (S256) helpers for browser login."""

from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import urlencode


def generate_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge_s256) per RFC 7636."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_authorization_url(
    *,
    issuer: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    scope: str = "openid profile email",
) -> str:
    params = urlencode(
        {
            "client_id": client_id,
            "response_type": "code",
            "scope": scope,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    return f"{issuer.rstrip('/')}/protocol/openid-connect/auth?{params}"
