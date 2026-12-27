"""Atomic per-minute rate limit stores (PostgreSQL and in-memory for isolated unit tests)."""

from __future__ import annotations

import asyncio
import math
import time
from dataclasses import dataclass
from typing import Protocol

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker


@dataclass(frozen=True)
class QuotaCheckResult:
    allowed: bool
    current_count: int
    limit: int
    retry_after_seconds: int


class QuotaStore(Protocol):
    async def acquire(
        self,
        *,
        user_subject: str,
        model_alias: str,
        limit: int,
        now_epoch: float | None = None,
    ) -> QuotaCheckResult:
        ...


def _window_bounds(now_epoch: float) -> tuple[int, int]:
    window_start = int(now_epoch // 60) * 60
    retry_after = max(1, int(math.ceil((window_start + 60) - now_epoch)))
    return window_start, retry_after


class PostgresQuotaStore:
    """Atomically increments per-(user, model, minute) counter in PostgreSQL."""

    _ATOMIC_UPSERT_SQL = text(
        """
        INSERT INTO quota_buckets (user_subject, model_alias, window_start_epoch, request_count)
        VALUES (:user_subject, :model_alias, :window_start, 1)
        ON CONFLICT (user_subject, model_alias, window_start_epoch)
        DO UPDATE SET request_count = quota_buckets.request_count + 1
        WHERE quota_buckets.request_count < :limit
        RETURNING request_count
        """
    )

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def acquire(
        self,
        *,
        user_subject: str,
        model_alias: str,
        limit: int,
        now_epoch: float | None = None,
    ) -> QuotaCheckResult:
        now = time.time() if now_epoch is None else now_epoch
        window_start, retry_after = _window_bounds(now)
        if limit <= 0:
            return QuotaCheckResult(
                allowed=False,
                current_count=0,
                limit=0,
                retry_after_seconds=retry_after,
            )

        async with self._session_factory() as session:
            async with session.begin():
                result = await session.execute(
                    self._ATOMIC_UPSERT_SQL,
                    {
                        "user_subject": user_subject,
                        "model_alias": model_alias,
                        "window_start": window_start,
                        "limit": limit,
                    },
                )
                row = result.first()

        if row is None:
            return QuotaCheckResult(
                allowed=False,
                current_count=limit,
                limit=limit,
                retry_after_seconds=retry_after,
            )
        return QuotaCheckResult(
            allowed=True,
            current_count=int(row[0]),
            limit=limit,
            retry_after_seconds=0,
        )


class InMemoryQuotaStore:
    """Asyncio-locked in-memory quota store with identical semantics for unit tests."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._counts: dict[tuple[str, str, int], int] = {}

    def reset(self) -> None:
        self._counts.clear()

    async def acquire(
        self,
        *,
        user_subject: str,
        model_alias: str,
        limit: int,
        now_epoch: float | None = None,
    ) -> QuotaCheckResult:
        now = time.time() if now_epoch is None else now_epoch
        window_start, retry_after = _window_bounds(now)
        if limit <= 0:
            return QuotaCheckResult(
                allowed=False,
                current_count=0,
                limit=0,
                retry_after_seconds=retry_after,
            )

        key = (user_subject, model_alias, window_start)
        async with self._lock:
            current = self._counts.get(key, 0)
            if current >= limit:
                return QuotaCheckResult(
                    allowed=False,
                    current_count=current,
                    limit=limit,
                    retry_after_seconds=retry_after,
                )
            self._counts[key] = current + 1
            return QuotaCheckResult(
                allowed=True,
                current_count=current + 1,
                limit=limit,
                retry_after_seconds=0,
            )
