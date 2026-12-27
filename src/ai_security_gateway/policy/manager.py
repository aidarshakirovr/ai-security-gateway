"""Policy lifecycle manager: drafts, diff, test impact simulation, atomic publish, and rollback."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import yaml
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_security_gateway.db.models import PolicyDraftRow, PolicyVersionRow
from ai_security_gateway.errors import GatewayError
from ai_security_gateway.policy.engine import PolicyEngine
from ai_security_gateway.policy.models import PolicyDocument


@dataclass(frozen=True)
class FieldDiff:
    field: str
    old: Any
    new: Any

    def to_dict(self) -> dict[str, Any]:
        return {"field": self.field, "old": self.old, "new": self.new}


@dataclass(frozen=True)
class TestCaseImpact:
    case_id: str
    description: str
    before: str
    after: str
    changed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "description": self.description,
            "before": self.before,
            "after": self.after,
            "changed": self.changed,
        }


@dataclass(frozen=True)
class PolicyVersionRecord:
    version: str
    base_version: str | None
    restored_from: str | None
    author: str
    comment: str
    diff: list[dict[str, Any]]
    content_yaml: str
    is_active: bool
    created_at_utc: datetime


@dataclass(frozen=True)
class PolicyDraftRecord:
    draft_id: int
    base_version: str
    author: str
    comment: str
    content_yaml: str
    updated_at_utc: datetime


@dataclass(frozen=True)
class PolicyComparison:
    base_version: str
    changes: list[FieldDiff]
    test_impacts: list[TestCaseImpact]

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_version": self.base_version,
            "changes": [c.to_dict() for c in self.changes],
            "test_impacts": [t.to_dict() for t in self.test_impacts],
        }


def _next_semver_patch(current_version: str) -> str:
    parts = current_version.strip().split(".")
    if len(parts) == 3 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.{parts[1]}.{int(parts[2]) + 1}"
    return f"{current_version}.1"


def validate_candidate_policy(doc: PolicyDocument) -> None:
    """Enforce mandatory security invariants on any edited policy."""
    if not doc.security.block_secrets:
        raise GatewayError(
            status_code=422,
            reason_code="MANDATORY_SECRET_CHECK_REQUIRED",
            message="Отключение обязательной проверки секретов запрещено политикой платформы.",
        )


def compute_policy_diff(current: PolicyDocument, candidate: PolicyDocument) -> list[FieldDiff]:
    """Compute structured diff across allowed editable policy fields."""
    diffs: list[FieldDiff] = []

    all_models = sorted(set(current.models.keys()) | set(candidate.models.keys()))
    for model_name in all_models:
        old_m = current.models.get(model_name)
        new_m = candidate.models.get(model_name)
        old_enabled = old_m.enabled if old_m else None
        new_enabled = new_m.enabled if new_m else None
        if old_enabled != new_enabled:
            diffs.append(FieldDiff(f"models.{model_name}.enabled", old_enabled, new_enabled))
        old_tok = old_m.max_response_tokens if old_m else None
        new_tok = new_m.max_response_tokens if new_m else None
        if old_tok != new_tok:
            diffs.append(
                FieldDiff(f"models.{model_name}.max_response_tokens", old_tok, new_tok)
            )

    all_roles = sorted(set(current.roles.keys()) | set(candidate.roles.keys()))
    for role_name in all_roles:
        old_r = current.roles.get(role_name)
        new_r = candidate.roles.get(role_name)
        for attr in ("allowed_models", "allowed_tools", "rate_limit_per_minute"):
            old_v = getattr(old_r, attr, None) if old_r else None
            new_v = getattr(new_r, attr, None) if new_r else None
            if old_v != new_v:
                diffs.append(FieldDiff(f"roles.{role_name}.{attr}", old_v, new_v))

    for attr in ("block_secrets", "mask_pii", "allowed_pii_categories"):
        old_v = getattr(current.security, attr)
        new_v = getattr(candidate.security, attr)
        if old_v != new_v:
            diffs.append(FieldDiff(f"security.{attr}", old_v, new_v))

    return diffs


def simulate_policy_impact(
    current: PolicyDocument,
    candidate: PolicyDocument,
) -> list[TestCaseImpact]:
    """Evaluate deterministic synthetic test cases against current vs candidate policy."""
    cur_engine = PolicyEngine(current)
    cand_engine = PolicyEngine(candidate)

    cases: list[tuple[str, str, str, str]] = []

    c1_cur = cur_engine.evaluate_chat_access(frozenset({"employee"}), "local-chat")
    c1_new = cand_engine.evaluate_chat_access(frozenset({"employee"}), "local-chat")
    cases.append(
        (
            "employee_chat_local",
            "Доступ employee к модели local-chat и минутный лимит",
            (
                f"{c1_cur.reason_code} "
                f"(limit={c1_cur.rate_limit_per_minute}/min, tokens={c1_cur.max_response_tokens})"
            ),
            (
                f"{c1_new.reason_code} "
                f"(limit={c1_new.rate_limit_per_minute}/min, tokens={c1_new.max_response_tokens})"
            ),
        )
    )

    c2_cur = cur_engine.evaluate_chat_access(frozenset({"auditor"}), "local-chat")
    c2_new = cand_engine.evaluate_chat_access(frozenset({"auditor"}), "local-chat")
    cases.append(
        (
            "auditor_chat_denied",
            "Запрет чата для роли auditor",
            c2_cur.reason_code,
            c2_new.reason_code,
        )
    )

    c3_cur = cur_engine.evaluate_tool_access(
        roles=frozenset({"employee"}),
        tool_permissions=frozenset({"tickets:read"}),
        tool_name="tickets.read",
        required_permission="tickets:read",
    )
    c3_new = cand_engine.evaluate_tool_access(
        roles=frozenset({"employee"}),
        tool_permissions=frozenset({"tickets:read"}),
        tool_name="tickets.read",
        required_permission="tickets:read",
    )
    cases.append(
        (
            "employee_mcp_read",
            "MCP-инструмент tickets.read для employee",
            c3_cur.reason_code,
            c3_new.reason_code,
        )
    )

    c4_cur = cur_engine.evaluate_tool_access(
        roles=frozenset({"employee"}),
        tool_permissions=frozenset({"tickets:create_draft"}),
        tool_name="tickets.create_draft",
        required_permission="tickets:create_draft",
    )
    c4_new = cand_engine.evaluate_tool_access(
        roles=frozenset({"employee"}),
        tool_permissions=frozenset({"tickets:create_draft"}),
        tool_name="tickets.create_draft",
        required_permission="tickets:create_draft",
    )
    cases.append(
        (
            "employee_mcp_draft",
            "MCP-инструмент tickets.create_draft для employee",
            c4_cur.reason_code,
            c4_new.reason_code,
        )
    )

    cases.append(
        (
            "pii_masking_policy",
            "Обезличивание персональных данных (EMAIL/PHONE)",
            (
                f"mask_pii={current.security.mask_pii} "
                f"({','.join(current.security.allowed_pii_categories)})"
            ),
            (
                f"mask_pii={candidate.security.mask_pii} "
                f"({','.join(candidate.security.allowed_pii_categories)})"
            ),
        )
    )

    cases.append(
        (
            "mandatory_secret_blocking",
            "Обязательная блокировка секретов (неотключаема)",
            f"block_secrets={current.security.block_secrets}",
            f"block_secrets={candidate.security.block_secrets}",
        )
    )

    return [
        TestCaseImpact(
            case_id=cid,
            description=desc,
            before=before,
            after=after,
            changed=(before != after),
        )
        for cid, desc, before, after in cases
    ]


class PolicyStore(Protocol):
    async def ensure_seeded(self, initial_doc: PolicyDocument) -> None: ...
    async def list_versions(self) -> list[PolicyVersionRecord]: ...
    async def get_version(self, version: str) -> PolicyVersionRecord | None: ...
    async def get_latest_draft(self) -> PolicyDraftRecord | None: ...
    async def save_draft(
        self, *, base_version: str, author: str, comment: str, content_yaml: str
    ) -> PolicyDraftRecord: ...
    async def publish_version(
        self,
        *,
        version: str,
        base_version: str,
        restored_from: str | None,
        author: str,
        comment: str,
        diff: list[dict[str, Any]],
        content_yaml: str,
    ) -> PolicyVersionRecord: ...


class InMemoryPolicyStore:
    """In-memory versioned policy store for unit tests and simulator runs."""

    def __init__(self, initial_doc: PolicyDocument | None = None) -> None:
        self._versions: list[PolicyVersionRecord] = []
        self._drafts: list[PolicyDraftRecord] = []
        if initial_doc is not None:
            self._seed_sync(initial_doc)

    def _seed_sync(self, doc: PolicyDocument) -> None:
        if self._versions:
            return
        self._versions.append(
            PolicyVersionRecord(
                version=doc.version,
                base_version=None,
                restored_from=None,
                author="system",
                comment="Начальная версия политики из файла конфигурации",
                diff=[],
                content_yaml=yaml.safe_dump(doc.model_dump(), sort_keys=False, allow_unicode=True),
                is_active=True,
                created_at_utc=datetime.now(UTC),
            )
        )

    async def ensure_seeded(self, initial_doc: PolicyDocument) -> None:
        self._seed_sync(initial_doc)

    async def list_versions(self) -> list[PolicyVersionRecord]:
        return list(reversed(self._versions))

    async def get_version(self, version: str) -> PolicyVersionRecord | None:
        for rec in self._versions:
            if rec.version == version:
                return rec
        return None

    async def get_latest_draft(self) -> PolicyDraftRecord | None:
        return self._drafts[-1] if self._drafts else None

    async def save_draft(
        self, *, base_version: str, author: str, comment: str, content_yaml: str
    ) -> PolicyDraftRecord:
        draft = PolicyDraftRecord(
            draft_id=len(self._drafts) + 1,
            base_version=base_version,
            author=author,
            comment=comment,
            content_yaml=content_yaml,
            updated_at_utc=datetime.now(UTC),
        )
        self._drafts.append(draft)
        return draft

    async def publish_version(
        self,
        *,
        version: str,
        base_version: str,
        restored_from: str | None,
        author: str,
        comment: str,
        diff: list[dict[str, Any]],
        content_yaml: str,
    ) -> PolicyVersionRecord:
        self._versions = [
            PolicyVersionRecord(
                version=v.version,
                base_version=v.base_version,
                restored_from=v.restored_from,
                author=v.author,
                comment=v.comment,
                diff=v.diff,
                content_yaml=v.content_yaml,
                is_active=False,
                created_at_utc=v.created_at_utc,
            )
            for v in self._versions
        ]
        rec = PolicyVersionRecord(
            version=version,
            base_version=base_version,
            restored_from=restored_from,
            author=author,
            comment=comment,
            diff=diff,
            content_yaml=content_yaml,
            is_active=True,
            created_at_utc=datetime.now(UTC),
        )
        self._versions.append(rec)
        return rec


class PostgresPolicyStore:
    """Transactional PostgreSQL policy version and draft store."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    @staticmethod
    def _to_record(row: PolicyVersionRow) -> PolicyVersionRecord:
        try:
            diff_data = json.loads(row.diff_json or "[]")
        except json.JSONDecodeError:
            diff_data = []
        return PolicyVersionRecord(
            version=row.version,
            base_version=row.base_version,
            restored_from=row.restored_from,
            author=row.author,
            comment=row.comment,
            diff=diff_data if isinstance(diff_data, list) else [],
            content_yaml=row.content_yaml,
            is_active=row.is_active,
            created_at_utc=row.created_at_utc,
        )

    async def ensure_seeded(self, initial_doc: PolicyDocument) -> None:
        async with self._session_factory() as session:
            res = await session.execute(select(PolicyVersionRow).limit(1))
            existing = res.scalar_one_or_none()
            if existing is not None:
                return
            row = PolicyVersionRow(
                version=initial_doc.version,
                base_version=None,
                restored_from=None,
                author="system",
                comment="Начальная версия политики из файла конфигурации",
                diff_json="[]",
                content_yaml=yaml.safe_dump(
                    initial_doc.model_dump(), sort_keys=False, allow_unicode=True
                ),
                is_active=True,
                created_at_utc=datetime.now(UTC),
            )
            session.add(row)
            await session.commit()

    async def list_versions(self) -> list[PolicyVersionRecord]:
        async with self._session_factory() as session:
            rows = (
                await session.execute(
                    select(PolicyVersionRow).order_by(PolicyVersionRow.created_at_utc.desc())
                )
            ).scalars().all()
        return [self._to_record(r) for r in rows]

    async def get_version(self, version: str) -> PolicyVersionRecord | None:
        async with self._session_factory() as session:
            row = await session.get(PolicyVersionRow, version)
        return self._to_record(row) if row is not None else None

    async def get_latest_draft(self) -> PolicyDraftRecord | None:
        async with self._session_factory() as session:
            row = (
                await session.execute(
                    select(PolicyDraftRow).order_by(PolicyDraftRow.id.desc()).limit(1)
                )
            ).scalar_one_or_none()
        if row is None:
            return None
        return PolicyDraftRecord(
            draft_id=row.id,
            base_version=row.base_version,
            author=row.author,
            comment=row.comment,
            content_yaml=row.content_yaml,
            updated_at_utc=row.updated_at_utc,
        )

    async def save_draft(
        self, *, base_version: str, author: str, comment: str, content_yaml: str
    ) -> PolicyDraftRecord:
        async with self._session_factory() as session:
            row = PolicyDraftRow(
                base_version=base_version,
                author=author,
                comment=comment[:256],
                content_yaml=content_yaml,
                updated_at_utc=datetime.now(UTC),
            )
            session.add(row)
            await session.commit()
            await session.refresh(row)
        return PolicyDraftRecord(
            draft_id=row.id,
            base_version=row.base_version,
            author=row.author,
            comment=row.comment,
            content_yaml=row.content_yaml,
            updated_at_utc=row.updated_at_utc,
        )

    async def publish_version(
        self,
        *,
        version: str,
        base_version: str,
        restored_from: str | None,
        author: str,
        comment: str,
        diff: list[dict[str, Any]],
        content_yaml: str,
    ) -> PolicyVersionRecord:
        async with self._session_factory() as session:
            await session.execute(update(PolicyVersionRow).values(is_active=False))
            row = PolicyVersionRow(
                version=version,
                base_version=base_version,
                restored_from=restored_from,
                author=author,
                comment=comment[:256],
                diff_json=json.dumps(diff, ensure_ascii=False),
                content_yaml=content_yaml,
                is_active=True,
                created_at_utc=datetime.now(UTC),
            )
            session.add(row)
            await session.commit()
            await session.refresh(row)
        return self._to_record(row)


class PolicyManager:
    """Coordinates policy validation, diff preview, locking, publish, and rollback."""

    def __init__(self, engine: PolicyEngine, store: PolicyStore) -> None:
        self._engine = engine
        self._store = store

    async def ensure_ready(self) -> None:
        if self._engine.is_loaded:
            await self._store.ensure_seeded(self._engine.document)

    async def load_active(self) -> None:
        """Restore the active published policy from the store after a restart."""
        await self.ensure_ready()
        for record in await self._store.list_versions():
            if record.is_active:
                doc = PolicyDocument.model_validate(yaml.safe_load(record.content_yaml))
                self._engine.update_document(doc)
                return

    def compare(self, candidate: PolicyDocument) -> PolicyComparison:
        validate_candidate_policy(candidate)
        current = self._engine.document
        return PolicyComparison(
            base_version=current.version,
            changes=compute_policy_diff(current, candidate),
            test_impacts=simulate_policy_impact(current, candidate),
        )

    async def save_draft(
        self,
        *,
        base_version: str,
        candidate: PolicyDocument,
        author: str,
        comment: str = "",
    ) -> tuple[PolicyDraftRecord, PolicyComparison]:
        await self.ensure_ready()
        validate_candidate_policy(candidate)
        current = self._engine.document
        if base_version != current.version:
            raise GatewayError(
                status_code=409,
                reason_code="POLICY_VERSION_CONFLICT",
                message=(
                    f"Конфликт версий политики: ожидалась {base_version}, "
                    f"активна {current.version}. Обновите страницу перед сохранением."
                ),
            )
        comparison = self.compare(candidate)
        yaml_text = yaml.safe_dump(candidate.model_dump(), sort_keys=False, allow_unicode=True)
        draft = await self._store.save_draft(
            base_version=base_version,
            author=author,
            comment=comment.strip(),
            content_yaml=yaml_text,
        )
        return draft, comparison

    async def publish(
        self,
        *,
        base_version: str,
        candidate: PolicyDocument,
        author: str,
        comment: str,
    ) -> PolicyVersionRecord:
        await self.ensure_ready()
        clean_comment = comment.strip()
        if len(clean_comment) < 3:
            raise GatewayError(
                status_code=422,
                reason_code="COMMENT_REQUIRED",
                message=(
                    "Для публикации политики требуется осмысленный комментарий "
                    "(минимум 3 символа)."
                ),
            )
        validate_candidate_policy(candidate)
        current = self._engine.document
        if base_version != current.version:
            raise GatewayError(
                status_code=409,
                reason_code="POLICY_VERSION_CONFLICT",
                message=(
                    f"Конфликт версий: политика изменилась с {base_version} на {current.version}. "
                    "Устаревшие изменения отклонены."
                ),
            )
        diffs = compute_policy_diff(current, candidate)
        new_version = _next_semver_patch(current.version)
        published_doc = candidate.model_copy(update={"version": new_version})
        yaml_text = yaml.safe_dump(published_doc.model_dump(), sort_keys=False, allow_unicode=True)

        record = await self._store.publish_version(
            version=new_version,
            base_version=current.version,
            restored_from=None,
            author=author,
            comment=clean_comment,
            diff=[d.to_dict() for d in diffs],
            content_yaml=yaml_text,
        )
        self._engine.update_document(published_doc)
        return record

    async def rollback(
        self,
        *,
        target_version: str,
        base_version: str,
        author: str,
        comment: str,
    ) -> PolicyVersionRecord:
        await self.ensure_ready()
        clean_comment = comment.strip()
        if len(clean_comment) < 3:
            raise GatewayError(
                status_code=422,
                reason_code="COMMENT_REQUIRED",
                message="Для отката политики требуется указать причину (минимум 3 символа).",
            )
        current = self._engine.document
        if base_version != current.version:
            raise GatewayError(
                status_code=409,
                reason_code="POLICY_VERSION_CONFLICT",
                message=(
                    f"Конфликт версий при откате: ожидалась {base_version}, "
                    f"активна {current.version}."
                ),
            )
        target_rec = await self._store.get_version(target_version)
        if target_rec is None:
            raise GatewayError(
                status_code=404,
                reason_code="POLICY_VERSION_NOT_FOUND",
                message="Указанная версия политики для отката не найдена.",
            )
        raw = yaml.safe_load(target_rec.content_yaml)
        target_doc = PolicyDocument.model_validate(raw)
        validate_candidate_policy(target_doc)

        diffs = compute_policy_diff(current, target_doc)
        new_version = _next_semver_patch(current.version)
        restored_doc = target_doc.model_copy(update={"version": new_version})
        yaml_text = yaml.safe_dump(restored_doc.model_dump(), sort_keys=False, allow_unicode=True)

        record = await self._store.publish_version(
            version=new_version,
            base_version=current.version,
            restored_from=target_version,
            author=author,
            comment=clean_comment,
            diff=[d.to_dict() for d in diffs],
            content_yaml=yaml_text,
        )
        self._engine.update_document(restored_doc)
        return record

    async def list_versions(self) -> list[PolicyVersionRecord]:
        await self.ensure_ready()
        return await self._store.list_versions()

    async def get_latest_draft(self) -> PolicyDraftRecord | None:
        await self.ensure_ready()
        return await self._store.get_latest_draft()
