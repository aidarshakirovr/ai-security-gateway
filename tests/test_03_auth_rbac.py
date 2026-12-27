"""Section 03 verification: Keycloak OIDC/JWKS token verification, RBAC, and zero model calls."""

from __future__ import annotations

import time

import httpx
import jwt
import pytest

from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.main import create_app
from tests.conftest import TEST_AUDIENCE, TEST_ISSUER, TokenFactory

VALID_CHAT_BODY = {
    "model": "local-chat",
    "messages": [{"role": "user", "content": "Обычный запрос сотрудника"}],
    "stream": False,
}


@pytest.mark.asyncio
async def test_expired_token_returns_401_and_zero_model_calls(
    token_factory: TokenFactory,
) -> None:
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier())
    expired = token_factory.mint_token(roles=["employee"], exp_offset=-60)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {expired}"},
            json=VALID_CHAT_BODY,
        )

    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "AUTH_TOKEN_EXPIRED"
    assert sim.call_count == 0


@pytest.mark.asyncio
async def test_wrong_audience_returns_401_and_zero_model_calls(
    token_factory: TokenFactory,
) -> None:
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier())
    wrong_aud = token_factory.mint_token(roles=["employee"], aud="some-other-service")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {wrong_aud}"},
            json=VALID_CHAT_BODY,
        )

    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "AUTH_INVALID_AUDIENCE"
    assert sim.call_count == 0


@pytest.mark.asyncio
async def test_role_spoofing_in_headers_and_body_is_ignored_zero_calls(
    token_factory: TokenFactory,
) -> None:
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier())
    # Token has NO employee role (only auditor)
    auditor_token = token_factory.mint_token(username="demo-auditor", roles=["auditor"])

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # Attempt 1: spoof via custom headers
        resp_hdr = await client.post(
            "/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {auditor_token}",
                "X-Roles": "employee,admin",
                "X-User-Role": "employee",
            },
            json=VALID_CHAT_BODY,
        )
        # Attempt 2: spoof via extra field in body
        resp_body = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {auditor_token}"},
            json={**VALID_CHAT_BODY, "roles": ["employee"]},
        )

    assert resp_hdr.status_code == 403
    assert resp_body.status_code == 422
    assert sim.call_count == 0


@pytest.mark.asyncio
async def test_auditor_and_admin_cannot_call_chat_but_can_use_own_routes(
    token_factory: TokenFactory,
) -> None:
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier())

    auditor_tok = token_factory.mint_token(username="demo-auditor", roles=["auditor"])
    admin_tok = token_factory.mint_token(username="demo-admin", roles=["admin"])
    emp_tok = token_factory.mint_token(
        username="demo-employee", roles=["employee", "tickets:read"]
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # Auditor -> chat forbidden (0 calls), audit allowed
        r_aud_chat = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {auditor_tok}"},
            json=VALID_CHAT_BODY,
        )
        r_aud_log = await client.get(
            "/api/v1/audit/events",
            headers={"Authorization": f"Bearer {auditor_tok}"},
        )
        r_aud_pol = await client.get(
            "/api/v1/policies/current",
            headers={"Authorization": f"Bearer {auditor_tok}"},
        )

        # Admin -> chat forbidden (0 calls), policy allowed, audit forbidden
        r_adm_chat = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json=VALID_CHAT_BODY,
        )
        r_adm_pol = await client.get(
            "/api/v1/policies/current",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        r_adm_log = await client.get(
            "/api/v1/audit/events",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )

        # Employee -> audit & policy forbidden
        r_emp_log = await client.get(
            "/api/v1/audit/events",
            headers={"Authorization": f"Bearer {emp_tok}"},
        )
        r_emp_pol = await client.get(
            "/api/v1/policies/current",
            headers={"Authorization": f"Bearer {emp_tok}"},
        )

    assert r_aud_chat.status_code == 403
    assert r_aud_log.status_code == 200
    assert r_aud_pol.status_code == 403

    assert r_adm_chat.status_code == 403
    assert r_adm_pol.status_code == 200
    assert r_adm_log.status_code == 403

    assert r_emp_log.status_code == 403
    assert r_emp_pol.status_code == 403
    assert sim.call_count == 0


@pytest.mark.asyncio
async def test_id_token_nbf_and_disallowed_algorithm_rejected(
    token_factory: TokenFactory,
) -> None:
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier())

    id_token = token_factory.mint_token(roles=["employee"], typ="ID")
    future_nbf = token_factory.mint_token(roles=["employee"], nbf_offset=120)
    hs256_token = jwt.encode(
        {
            "sub": "attacker",
            "iss": TEST_ISSUER,
            "aud": TEST_AUDIENCE,
            "exp": int(time.time()) + 300,
            "realm_access": {"roles": ["employee"]},
        },
        "symmetric-secret-for-test-only-32bytes!",
        algorithm="HS256",
        headers={"kid": "test-rsa-key-1"},
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        r_id = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {id_token}"},
            json=VALID_CHAT_BODY,
        )
        r_nbf = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {future_nbf}"},
            json=VALID_CHAT_BODY,
        )
        r_alg = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {hs256_token}"},
            json=VALID_CHAT_BODY,
        )

    assert r_id.status_code == 401
    assert r_id.json()["error"]["code"] == "AUTH_ID_TOKEN_REJECTED"
    assert r_nbf.status_code == 401
    assert r_nbf.json()["error"]["code"] == "AUTH_TOKEN_NOT_YET_VALID"
    assert r_alg.status_code == 401
    assert r_alg.json()["error"]["code"] == "AUTH_DISALLOWED_ALGORITHM"
    assert sim.call_count == 0


@pytest.mark.asyncio
async def test_jwks_outage_fails_closed_with_zero_model_calls(
    token_factory: TokenFactory,
) -> None:
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier(fail_jwks=True))
    token = token_factory.mint_token(roles=["employee"])

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {token}"},
            json=VALID_CHAT_BODY,
        )

    assert resp.status_code == 503
    assert resp.json()["error"]["code"] == "AUTH_JWKS_UNAVAILABLE"
    assert sim.call_count == 0


@pytest.mark.asyncio
async def test_tool_permissions_parsed_separately_and_pkce_config_exposed(
    token_factory: TokenFactory,
) -> None:
    verifier = token_factory.make_verifier()
    tok = token_factory.mint_token(roles=["employee", "tickets:read"])
    user = await verifier.verify_access_token(tok)
    assert user.has_role("employee")
    assert user.has_tool_permission("tickets:read")
    assert not user.has_tool_permission("tickets:draft")

    app = create_app(adapter=SimulatorAdapter(), jwks_client=verifier)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        cfg = await client.get("/auth/oidc/config")
    assert cfg.status_code == 200
    data = cfg.json()
    assert data["flow"] == "authorization_code_pkce_s256"
    assert "code_challenge_method=S256" in data["authorization_endpoint_example"]
