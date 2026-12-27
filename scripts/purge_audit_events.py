#!/usr/bin/env python3
"""Retention job: purge audit_events older than 30 days (run under retention DB role)."""

from __future__ import annotations

import argparse
import asyncio
import os

from ai_security_gateway.audit.logger import DEFAULT_RETENTION_DAYS, PostgresAuditRecorder
from ai_security_gateway.db.base import create_engine_and_sessionmaker


async def _run(database_url: str, retention_days: int) -> int:
    engine, session_factory = create_engine_and_sessionmaker(database_url)
    try:
        recorder = PostgresAuditRecorder(session_factory)
        return await recorder.purge_older_than(retention_days=retention_days)
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Purge expired audit_events rows.")
    parser.add_argument(
        "--retention-days",
        type=int,
        default=DEFAULT_RETENTION_DAYS,
        help="Retention period in days (default: 30).",
    )
    args = parser.parse_args()
    db_url = os.environ["DATABASE_URL"]
    deleted = asyncio.run(_run(db_url, args.retention_days))
    print(f"Purged {deleted} audit_events rows older than {args.retention_days} days.")


if __name__ == "__main__":
    main()
