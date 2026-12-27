"""Short-lived confirmation proposal stores (in-memory and atomic PostgreSQL).

Guarantees:
- Opaque cryptographic proposal_id and idempotency_key.
- Consent bound to (user_subject, tool_name, sanitized_arguments_hash, policy_version).
- Atomic pending -> executing claim so concurrent confirmations execute at most once.
- Temporary sanitized arguments are wiped immediately upon completion, cancel, expiry, or rejection.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_security_gateway.db.models import ToolProposalRow

ProposalStatus = Literal[
    "pending",
    "executing",
    "completed",
    "cancelled",
    "expired",
    "rejected",
    "failed",
]

ClaimOutcome = Literal[
    "claimed",
    "not_found",
    "owner_mismatch",
    "expired",
    "cancelled",
    "already_used",
    "policy_mismatch",
]


@dataclass
class ToolProposal:
    proposal_id: str
    user_subject: str
    user_alias: str
    tool_name: str
    sanitized_arguments: dict[str, Any] | None
    arguments_hash: str
    policy_version: str
    idempotency_key: str
    status: ProposalStatus
    created_at_utc: datetime
    expires_at_utc: datetime
    completed_at_utc: datetime | None = None
    result_reference: str | None = None


@dataclass(frozen=True)
class ClaimResult:
    outcome: ClaimOutcome
    proposal: ToolProposal | None = None


def compute_arguments_hash(sanitized_arguments: dict[str, Any]) -> str:
    canonical = json.dumps(
        sanitized_arguments, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _row_to_proposal(row: ToolProposalRow) -> ToolProposal:
    args = (
        json.loads(row.sanitized_arguments_json)
        if row.sanitized_arguments_json is not None
        else None
    )
    return ToolProposal(
        proposal_id=row.proposal_id,
        user_subject=row.user_subject,
        user_alias=row.user_alias,
        tool_name=row.tool_name,
        sanitized_arguments=args,
        arguments_hash=row.arguments_hash,
        policy_version=row.policy_version,
        idempotency_key=row.idempotency_key,
        status=row.status,  # type: ignore[arg-type]
        created_at_utc=row.created_at_utc,
        expires_at_utc=row.expires_at_utc,
        completed_at_utc=row.completed_at_utc,
        result_reference=row.result_reference,
    )


class ProposalStore(Protocol):
    async def create_proposal(
        self,
        *,
        user_subject: str,
        user_alias: str,
        tool_name: str,
        sanitized_arguments: dict[str, Any],
        policy_version: str,
        ttl_seconds: int = 300,
    ) -> ToolProposal:
        ...

    async def get_proposal(self, proposal_id: str) -> ToolProposal | None:
        ...

    async def cancel_proposal(
        self,
        *,
        proposal_id: str,
        user_subject: str,
    ) -> ClaimResult:
        ...

    async def atomic_claim_for_execution(
        self,
        *,
        proposal_id: str,
        user_subject: str,
        expected_policy_version: str,
        now: datetime | None = None,
    ) -> ClaimResult:
        ...

    async def mark_terminal(
        self,
        *,
        proposal_id: str,
        status: Literal["completed", "rejected", "failed", "expired"],
        result_reference: str | None = None,
    ) -> None:
        ...

    async def purge_expired_arguments(self, *, now: datetime | None = None) -> int:
        ...


class InMemoryProposalStore:
    """Asyncio-lock protected in-memory proposal store for deterministic tests."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._items: dict[str, ToolProposal] = {}

    async def create_proposal(
        self,
        *,
        user_subject: str,
        user_alias: str,
        tool_name: str,
        sanitized_arguments: dict[str, Any],
        policy_version: str,
        ttl_seconds: int = 300,
    ) -> ToolProposal:
        now = datetime.now(UTC)
        proposal = ToolProposal(
            proposal_id=f"prop_{secrets.token_urlsafe(24)}",
            user_subject=user_subject,
            user_alias=user_alias,
            tool_name=tool_name,
            sanitized_arguments=dict(sanitized_arguments),
            arguments_hash=compute_arguments_hash(sanitized_arguments),
            policy_version=policy_version,
            idempotency_key=f"idem_{secrets.token_urlsafe(24)}",
            status="pending",
            created_at_utc=now,
            expires_at_utc=now + timedelta(seconds=ttl_seconds),
        )
        async with self._lock:
            self._items[proposal.proposal_id] = proposal
        return proposal

    async def get_proposal(self, proposal_id: str) -> ToolProposal | None:
        async with self._lock:
            item = self._items.get(proposal_id)
            if item is None:
                return None
            if item.status == "pending" and datetime.now(UTC) >= item.expires_at_utc:
                item.status = "expired"
                item.sanitized_arguments = None
                item.completed_at_utc = datetime.now(UTC)
            return item

    async def cancel_proposal(
        self,
        *,
        proposal_id: str,
        user_subject: str,
    ) -> ClaimResult:
        now = datetime.now(UTC)
        async with self._lock:
            item = self._items.get(proposal_id)
            if item is None:
                return ClaimResult("not_found")
            if item.user_subject != user_subject:
                return ClaimResult("owner_mismatch")
            if item.status == "pending" and now >= item.expires_at_utc:
                item.status = "expired"
                item.sanitized_arguments = None
                item.completed_at_utc = now
                return ClaimResult("expired", item)
            if item.status == "cancelled":
                return ClaimResult("cancelled", item)
            if item.status != "pending":
                return ClaimResult("already_used", item)
            item.status = "cancelled"
            item.sanitized_arguments = None
            item.completed_at_utc = now
            return ClaimResult("claimed", item)

    async def atomic_claim_for_execution(
        self,
        *,
        proposal_id: str,
        user_subject: str,
        expected_policy_version: str,
        now: datetime | None = None,
    ) -> ClaimResult:
        ts = now or datetime.now(UTC)
        async with self._lock:
            item = self._items.get(proposal_id)
            if item is None:
                return ClaimResult("not_found")
            if item.user_subject != user_subject:
                return ClaimResult("owner_mismatch")
            if item.status == "cancelled":
                return ClaimResult("cancelled", item)
            if item.status == "expired":
                item.sanitized_arguments = None
                return ClaimResult("expired", item)
            if item.status != "pending":
                return ClaimResult("already_used", item)
            if ts >= item.expires_at_utc:
                item.status = "expired"
                item.sanitized_arguments = None
                item.completed_at_utc = ts
                return ClaimResult("expired", item)
            if item.policy_version != expected_policy_version:
                item.status = "rejected"
                item.sanitized_arguments = None
                item.completed_at_utc = ts
                return ClaimResult("policy_mismatch", item)

            # Atomic transition pending -> executing
            args_copy = dict(item.sanitized_arguments) if item.sanitized_arguments else {}
            item.status = "executing"
            snapshot = ToolProposal(
                proposal_id=item.proposal_id,
                user_subject=item.user_subject,
                user_alias=item.user_alias,
                tool_name=item.tool_name,
                sanitized_arguments=args_copy,
                arguments_hash=item.arguments_hash,
                policy_version=item.policy_version,
                idempotency_key=item.idempotency_key,
                status="executing",
                created_at_utc=item.created_at_utc,
                expires_at_utc=item.expires_at_utc,
            )
            return ClaimResult("claimed", snapshot)

    async def mark_terminal(
        self,
        *,
        proposal_id: str,
        status: Literal["completed", "rejected", "failed", "expired"],
        result_reference: str | None = None,
    ) -> None:
        async with self._lock:
            item = self._items.get(proposal_id)
            if item is not None:
                item.status = status
                item.sanitized_arguments = None
                item.completed_at_utc = datetime.now(UTC)
                if result_reference is not None:
                    item.result_reference = result_reference

    async def purge_expired_arguments(self, *, now: datetime | None = None) -> int:
        ts = now or datetime.now(UTC)
        count = 0
        async with self._lock:
            for item in self._items.values():
                if item.status == "pending" and ts >= item.expires_at_utc:
                    item.status = "expired"
                    item.sanitized_arguments = None
                    item.completed_at_utc = ts
                    count += 1
        return count


class PostgresProposalStore:
    """Atomic PostgreSQL proposal store using single-statement conditional UPDATE."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def create_proposal(
        self,
        *,
        user_subject: str,
        user_alias: str,
        tool_name: str,
        sanitized_arguments: dict[str, Any],
        policy_version: str,
        ttl_seconds: int = 300,
    ) -> ToolProposal:
        now = datetime.now(UTC)
        expires = now + timedelta(seconds=ttl_seconds)
        args_json = json.dumps(sanitized_arguments, sort_keys=True, ensure_ascii=False)
        row = ToolProposalRow(
            proposal_id=f"prop_{secrets.token_urlsafe(24)}",
            user_subject=user_subject,
            user_alias=user_alias,
            tool_name=tool_name,
            sanitized_arguments_json=args_json,
            arguments_hash=compute_arguments_hash(sanitized_arguments),
            policy_version=policy_version,
            idempotency_key=f"idem_{secrets.token_urlsafe(24)}",
            status="pending",
            created_at_utc=now,
            expires_at_utc=expires,
        )
        async with self._session_factory() as session:
            session.add(row)
            await session.commit()
            await session.refresh(row)
        return _row_to_proposal(row)

    async def get_proposal(self, proposal_id: str) -> ToolProposal | None:
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            row = await session.get(ToolProposalRow, proposal_id)
            if row is None:
                return None
            if row.status == "pending" and now >= row.expires_at_utc:
                row.status = "expired"
                row.sanitized_arguments_json = None
                row.completed_at_utc = now
                await session.commit()
            return _row_to_proposal(row)

    async def cancel_proposal(
        self,
        *,
        proposal_id: str,
        user_subject: str,
    ) -> ClaimResult:
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            stmt = (
                update(ToolProposalRow)
                .where(
                    ToolProposalRow.proposal_id == proposal_id,
                    ToolProposalRow.user_subject == user_subject,
                    ToolProposalRow.status == "pending",
                    ToolProposalRow.expires_at_utc > now,
                )
                .values(
                    status="cancelled",
                    sanitized_arguments_json=None,
                    completed_at_utc=now,
                )
                .returning(ToolProposalRow)
            )
            claimed = (await session.execute(stmt)).scalar_one_or_none()
            if claimed is not None:
                await session.commit()
                return ClaimResult("claimed", _row_to_proposal(claimed))

            row = await session.get(ToolProposalRow, proposal_id)
            if row is None:
                return ClaimResult("not_found")
            if row.user_subject != user_subject:
                return ClaimResult("owner_mismatch")
            if row.status == "pending" and now >= row.expires_at_utc:
                row.status = "expired"
                row.sanitized_arguments_json = None
                row.completed_at_utc = now
                await session.commit()
                return ClaimResult("expired", _row_to_proposal(row))
            if row.status == "cancelled":
                return ClaimResult("cancelled", _row_to_proposal(row))
            return ClaimResult("already_used", _row_to_proposal(row))

    async def atomic_claim_for_execution(
        self,
        *,
        proposal_id: str,
        user_subject: str,
        expected_policy_version: str,
        now: datetime | None = None,
    ) -> ClaimResult:
        ts = now or datetime.now(UTC)
        async with self._session_factory() as session:
            # Atomic conditional UPDATE: only ONE concurrent caller can claim pending -> executing
            stmt = (
                update(ToolProposalRow)
                .where(
                    ToolProposalRow.proposal_id == proposal_id,
                    ToolProposalRow.user_subject == user_subject,
                    ToolProposalRow.status == "pending",
                    ToolProposalRow.expires_at_utc > ts,
                    ToolProposalRow.policy_version == expected_policy_version,
                )
                .values(status="executing")
                .returning(ToolProposalRow)
            )
            claimed = (await session.execute(stmt)).scalar_one_or_none()
            if claimed is not None:
                await session.commit()
                return ClaimResult("claimed", _row_to_proposal(claimed))

            # Determine exact rejection reason without claiming
            row = (
                await session.execute(
                    select(ToolProposalRow).where(ToolProposalRow.proposal_id == proposal_id)
                )
            ).scalar_one_or_none()
            if row is None:
                return ClaimResult("not_found")
            if row.user_subject != user_subject:
                return ClaimResult("owner_mismatch")
            if row.status == "cancelled":
                return ClaimResult("cancelled", _row_to_proposal(row))
            if row.status == "expired":
                return ClaimResult("expired", _row_to_proposal(row))
            if row.status != "pending":
                return ClaimResult("already_used", _row_to_proposal(row))
            if ts >= row.expires_at_utc:
                row.status = "expired"
                row.sanitized_arguments_json = None
                row.completed_at_utc = ts
                await session.commit()
                return ClaimResult("expired", _row_to_proposal(row))
            if row.policy_version != expected_policy_version:
                row.status = "rejected"
                row.sanitized_arguments_json = None
                row.completed_at_utc = ts
                await session.commit()
                return ClaimResult("policy_mismatch", _row_to_proposal(row))
            return ClaimResult("already_used", _row_to_proposal(row))

    async def mark_terminal(
        self,
        *,
        proposal_id: str,
        status: Literal["completed", "rejected", "failed", "expired"],
        result_reference: str | None = None,
    ) -> None:
        now = datetime.now(UTC)
        values: dict[str, Any] = {
            "status": status,
            "sanitized_arguments_json": None,
            "completed_at_utc": now,
        }
        if result_reference is not None:
            values["result_reference"] = result_reference
        async with self._session_factory() as session:
            await session.execute(
                update(ToolProposalRow)
                .where(ToolProposalRow.proposal_id == proposal_id)
                .values(**values)
            )
            await session.commit()

    async def purge_expired_arguments(self, *, now: datetime | None = None) -> int:
        ts = now or datetime.now(UTC)
        async with self._session_factory() as session:
            res = await session.execute(
                update(ToolProposalRow)
                .where(
                    ToolProposalRow.status == "pending",
                    ToolProposalRow.expires_at_utc <= ts,
                )
                .values(
                    status="expired",
                    sanitized_arguments_json=None,
                    completed_at_utc=ts,
                )
            )
            await session.commit()
            return int(getattr(res, "rowcount", 0) or 0)
