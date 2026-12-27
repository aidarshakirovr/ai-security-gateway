"""Integration tests against a disposable PostgreSQL database (Section 15, item 87).

Runs only when AISG_TEST_DATABASE_URL is provided by scripts/test_isolated.sh.
"""

from __future__ import annotations

import os

import pytest
from sqlalchemy import text

from ai_security_gateway.audit.logger import PostgresAuditRecorder
from ai_security_gateway.db.base import create_engine_and_sessionmaker
from ai_security_gateway.metrics.aggregates import compute_overview_from_postgres

TEST_DB_URL = os.environ.get("AISG_TEST_DATABASE_URL", "")

pytestmark = pytest.mark.skipif(
    not TEST_DB_URL,
    reason=(
        "AISG_TEST_DATABASE_URL не задан: интеграционные тесты запускаются "
        "через make test-integration"
    ),
)


@pytest.mark.asyncio
async def test_migrations_created_expected_schema_in_disposable_db() -> None:
    engine, factory = create_engine_and_sessionmaker(TEST_DB_URL)
    try:
        async with factory() as session:
            db_name = (await session.execute(text("SELECT current_database()"))).scalar_one()
            user = (await session.execute(text("SELECT current_user"))).scalar_one()
            tables = set(
                (
                    await session.execute(
                        text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
                    )
                ).scalars()
            )
            head = (
                await session.execute(text("SELECT version_num FROM alembic_version"))
            ).scalar_one()
    finally:
        await engine.dispose()
    assert str(db_name).startswith("aisg_test_")
    assert str(user).startswith("aisg_test_role_")
    assert {
        "audit_events",
        "policy_versions",
        "policy_drafts",
        "quota_buckets",
        "tool_proposals",
    } <= tables
    assert head == "0004_ops_policy_and_metrics"


@pytest.mark.asyncio
async def test_audit_append_and_sql_aggregates_on_postgres() -> None:
    engine, factory = create_engine_and_sessionmaker(TEST_DB_URL)
    recorder = PostgresAuditRecorder(factory)
    try:
        await recorder.record(
            request_id="it-req-1",
            user_alias="it-emp-1",
            model_alias="local-chat",
            stage="input_security",
            decision="allow",
            reason_code="PII_MASKED_INPUT",
            policy_version="1.0.0/sec-1.0.0",
            duration_ms=5,
            pii_masked_count=2,
        )
        await recorder.record(
            request_id="it-req-2",
            user_alias="it-emp-2",
            model_alias="local-chat",
            stage="input_security",
            decision="deny",
            reason_code="SECRET_DETECTED",
            policy_version="1.0.0/sec-1.0.0",
            duration_ms=4,
            secret_matches_count=1,
        )
        async with factory() as session:
            kpi = await compute_overview_from_postgres(session, period="all")
            grants = (
                await session.execute(
                    text(
                        "SELECT privilege_type FROM information_schema.role_table_grants "
                        "WHERE table_name = 'audit_events' AND grantee = 'aisg_audit_writer'"
                    )
                )
            ).scalars().all()
    finally:
        await engine.dispose()
    assert kpi.chat_requests == 2
    assert kpi.policy_blocks == 1
    assert kpi.secrets_input == 1
    assert kpi.pii_masked_input == 2
    assert kpi.active_users == 2
    assert set(grants) == {"INSERT"}
