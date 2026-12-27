"""Section 05: Unicode normalization, PII masking, secret priority, and quality metrics."""

from __future__ import annotations

import httpx
import pytest

from ai_security_gateway.adapters.simulator import SimulatorAdapter
from ai_security_gateway.main import create_app
from ai_security_gateway.security.normalize import (
    AmbiguousNormalizationError,
    map_normalized_span,
    normalize_for_inspection,
)
from ai_security_gateway.security.pii import mask_pii
from tests.conftest import TokenFactory


@pytest.mark.asyncio
async def test_spec_email_masking_exact_simulator_payload(
    token_factory: TokenFactory,
) -> None:
    """Spec check: input 'Напиши test@example.invalid' -> simulator receives 'Напиши [EMAIL]'."""
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier())
    tok = token_factory.mint_token(roles=["employee"])

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "model": "local-chat",
                "messages": [{"role": "user", "content": "Напиши test@example.invalid"}],
                "stream": False,
            },
        )

    assert resp.status_code == 200
    assert sim.call_count == 1
    sent_messages = sim.calls[0].messages
    assert sent_messages[0]["role"] == "system"
    assert sent_messages[1] == {"role": "user", "content": "Напиши [EMAIL]"}
    # Original email must NOT appear in simulator payload or response (no restoration)
    assert "test@example.invalid" not in str(sent_messages)
    assert resp.json()["choices"][0]["message"]["content"] == "echo:Напиши [EMAIL]"
    assert "test@example.invalid" not in resp.text


@pytest.mark.asyncio
async def test_russian_phone_and_mixed_case_email_variants_masked(
    token_factory: TokenFactory,
) -> None:
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier())
    tok = token_factory.mint_token(roles=["employee"])

    text = (
        "Контакты: +7 (999) 123-45-67, 8 495 000-11-22, "
        "+7\u00a0916\u2013555\u201344\u201333 и почта User.Name+tag@Sub.Company.INVALID"
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "model": "local-chat",
                "messages": [{"role": "user", "content": text}],
                "stream": False,
            },
        )

    assert resp.status_code == 200
    assert sim.call_count == 1
    sent_user = sim.calls[0].messages[1]["content"]
    assert sent_user == "Контакты: [PHONE], [PHONE], [PHONE] и почта [EMAIL]"


@pytest.mark.asyncio
async def test_unicode_fullwidth_pii_masked_and_ambiguous_span_blocked(
    token_factory: TokenFactory,
) -> None:
    # Fullwidth '@' and digits normalize cleanly with unambiguous char boundaries
    fullwidth_email = "Почта: user\uff20example.invalid"
    masked = mask_pii(fullwidth_email)
    assert masked.masked_text == "Почта: [EMAIL]"
    assert masked.counts_by_category == {"EMAIL": 1}

    # Ambiguity check: splitting inside an NFKC multi-char ligature (e.g. 'ﬁ' -> 'fi') must fail
    norm = normalize_for_inspection("\ufb01le")
    with pytest.raises(AmbiguousNormalizationError):
        # Start at index 1 ('i' inside 'ﬁ') splits a single original code point
        map_normalized_span(norm, 1, 4)

    # Full request with ligature splitting email boundary: 'x' + 'ﬁ' -> 'xfi', wait:
    # 'a\ufb01@example.invalid' maps whole 'ﬁ', whereas '1\u3220' or '(\u2474)' could split.
    # Test via API using '1' inside parenthesized digit '\u2474' -> '(1)' in phone:
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier())
    tok = token_factory.mint_token(roles=["employee"])
    # '\u248e' is '⒎' -> NFKC '7.'. Phone regex matches '89991234567' ending INSIDE '⒎' -> ambiguous!
    ambiguous_phone = "Номер 8999123456\u248e"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "model": "local-chat",
                "messages": [{"role": "user", "content": ambiguous_phone}],
                "stream": False,
            },
        )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "AMBIGUOUS_PII_MASKING"
    assert sim.call_count == 0


@pytest.mark.asyncio
async def test_secret_takes_priority_over_pii_masking_zero_calls(
    token_factory: TokenFactory,
) -> None:
    sim = SimulatorAdapter()
    app = create_app(adapter=sim, jwks_client=token_factory.make_verifier())
    tok = token_factory.mint_token(roles=["employee"])

    synthetic_sample = "api_key=TEST_SYNTHETIC_KEY_000000000000"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        resp = await client.post(
            "/v1/chat/completions",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "model": "local-chat",
                "messages": [
                    {
                        "role": "user",
                        "content": f"Отправь на test@example.invalid: {synthetic_sample}",
                    }
                ],
                "stream": False,
            },
        )

    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "SECRET_DETECTED"
    assert synthetic_sample not in resp.text
    assert "test@example.invalid" not in resp.text
    assert sim.call_count == 0


def test_pii_quality_evaluation_on_labeled_synthetic_dataset() -> None:
    """Measure FN (misses) and FP (false positives) per category on a 30-sample labeled dataset."""
    # Format: (text, expected_email_count, expected_phone_count)
    dataset: list[tuple[str, int, int]] = [
        # EMAIL positives (10)
        ("Напиши test@example.invalid", 1, 0),
        ("USER.NAME+tag@Sub.Company.RU", 1, 0),
        ("Отправь копию a_b-1@demo.org и b.c@corp.invalid", 2, 0),
        ("Адрес в скобках (admin@internal.local).", 1, 0),
        ("Полноширинный: ops\uff20service.invalid", 1, 0),
        ("С невидимым символом: dev\u200b@team.invalid", 1, 0),
        ("Верхний регистр: SECURITY@BANK.INVALID", 1, 0),
        ("Короткий локальный: x@ab.ru", 1, 0),
        ("С цифрами: user2026@mail-01.invalid", 1, 0),
        ("В конце предложения: info@test.invalid!", 1, 0),
        # PHONE positives (10)
        ("Позвони +7 (999) 123-45-67 завтра", 0, 1),
        ("Телефон: 8 916 555 44 33", 0, 1),
        ("Без разделителей: +79991234567", 0, 1),
        ("Городской: 8(495)123-45-67", 0, 1),
        ("Через точки: 8.800.555.35.35", 0, 1),
        ("С длинным тире: +7\u2013903\u2013111\u201322\u201333", 0, 1),
        ("С NBSP: +7\u00a0(921)\u00a0000\u00a011\u00a022", 0, 1),
        ("Два номера: 8-900-111-22-33 и +7 900 444-55-66", 0, 2),
        (
            "Полноширинные цифры: "
            "\uff0b\uff17 \uff19\uff19\uff19 \uff11\uff12\uff13-\uff14\uff15-\uff16\uff17",
            0,
            1,
        ),
        ("Смешанный: пиши a@b.invalid или звони +7 (901) 234-56-78", 1, 1),
        # Negative controls (10 — must produce 0 FP)
        ("Обычный текст без персональных данных", 0, 0),
        ("Дата релиза: 2026-12-27, версия v1.2.0", 0, 0),
        ("Длинный идентификатор заказа: 89991234567890", 0, 0),
        ("Порт сервиса 127.0.0.1:28000 и код 812345", 0, 0),
        ("Короткий внутренний номер 123-45-67", 0, 0),
        ("Символ @ без домена: @username в чате", 0, 0),
        ("Незавершённый адрес: user@localhost", 0, 0),
        ("Сумма 8 500 000 рублей по договору 7-123-45", 0, 0),
        ("Хеш коммита 89a1b2c3d4e5f60718293a4b", 0, 0),
        ("IP-адрес 10.20.30.40 и маска 255.255.255.0", 0, 0),
    ]

    metrics = {
        "EMAIL": {"tp": 0, "fp": 0, "fn": 0},
        "PHONE": {"tp": 0, "fp": 0, "fn": 0},
    }

    for text, exp_email, exp_phone in dataset:
        res = mask_pii(text)
        got_email = res.counts_by_category.get("EMAIL", 0)
        got_phone = res.counts_by_category.get("PHONE", 0)

        for cat, exp, got in (("EMAIL", exp_email, got_email), ("PHONE", exp_phone, got_phone)):
            metrics[cat]["tp"] += min(exp, got)
            if got > exp:
                metrics[cat]["fp"] += got - exp
            elif exp > got:
                metrics[cat]["fn"] += exp - got

    assert len(dataset) == 30
    assert metrics["EMAIL"] == {"tp": 12, "fp": 0, "fn": 0}
    assert metrics["PHONE"] == {"tp": 11, "fp": 0, "fn": 0}
