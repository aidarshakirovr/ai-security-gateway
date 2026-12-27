#!/usr/bin/env bash
# Резервное копирование учебных политик и аудита и восстановление в пустую тестовую БД (раздел 16, п. 94).
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; source .env; set +a
PG_USER="${POSTGRES_USER:-aisg_app}"
SRC_DB="${POSTGRES_DB:-ai_gateway}"
RESTORE_DB="aisg_restore_check"
MARKER="aisg-restore-check"
BACKUP_DIR="../verification/backup"
mkdir -p "$BACKUP_DIR"
COMPOSE=(sudo -n docker compose)
psql_admin() { "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d postgres "$@"; }
psql_db() { local db="$1"; shift; "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$db" "$@"; }

TABLES="policy_versions policy_drafts audit_events"

snapshot() {
  local db="$1"
  for t in $TABLES; do
    psql_db "$db" -tAc "SELECT count(*) FROM $t;" | tr -d '[:space:]'
    printf ' '
  done
  echo
  psql_db "$db" -tAc "SELECT version || ':' || is_active FROM policy_versions ORDER BY created_at_utc, version;" | tr '\n' ' '
  echo
  psql_db "$db" -tAc "SELECT md5(string_agg(request_id || '|' || stage || '|' || decision || '|' || reason_code || '|' || policy_version, ',' ORDER BY id)) FROM audit_events;"
  psql_db "$db" -tAc "SELECT md5(string_agg(version || '|' || content_yaml || '|' || author || '|' || comment, ',' ORDER BY version)) FROM policy_versions;"
}

case "${1:-}" in
  backup)
    "${COMPOSE[@]}" exec -T postgres pg_dump -U "$PG_USER" -d "$SRC_DB" --format=custom \
      -t policy_versions -t policy_drafts -t audit_events > "$BACKUP_DIR/aisg_policies_audit.dump"
    echo "[backup] source snapshot (counts policy_versions/policy_drafts/audit_events, versions, hashes):"
    snapshot "$SRC_DB" | tee "$BACKUP_DIR/source_snapshot.txt"
    ls -l "$BACKUP_DIR/aisg_policies_audit.dump"
    ;;
  restore-check)
    psql_admin -c "DROP DATABASE IF EXISTS ${RESTORE_DB};" >/dev/null
    psql_admin -c "CREATE DATABASE ${RESTORE_DB};" >/dev/null
    psql_admin -c "COMMENT ON DATABASE ${RESTORE_DB} IS '${MARKER}';" >/dev/null
    # Схема создаётся миграциями, данные — из резервной копии (только данные).
    "${COMPOSE[@]}" run --rm --no-deps \
      -e DATABASE_URL="postgresql+asyncpg://${PG_USER}:${POSTGRES_PASSWORD}@postgres:5432/${RESTORE_DB}" \
      gateway-sim /app/.venv/bin/alembic upgrade head >/dev/null 2>&1
    "${COMPOSE[@]}" exec -T postgres pg_restore -U "$PG_USER" -d "$RESTORE_DB" --data-only --no-owner \
      < "$BACKUP_DIR/aisg_policies_audit.dump"
    echo "[restore] source:"
    snapshot "$SRC_DB" | tee /tmp/aisg_src_snap.txt
    echo "[restore] restored:"
    snapshot "$RESTORE_DB" | tee /tmp/aisg_dst_snap.txt
    if diff -q /tmp/aisg_src_snap.txt /tmp/aisg_dst_snap.txt >/dev/null; then
      echo "[restore] PASS: версии политик, количество событий и содержимое совпадают"
    else
      echo "[restore] FAIL: расхождение между исходной и восстановленной БД"
      diff /tmp/aisg_src_snap.txt /tmp/aisg_dst_snap.txt || true
    fi
    fk="$(psql_db "$RESTORE_DB" -tAc "SELECT count(*) FROM policy_versions WHERE is_active;")"
    echo "[restore] active policy versions in restored DB: $fk"
    marker="$(psql_admin -tAc "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = '${RESTORE_DB}';")"
    if [[ "$marker" == "$MARKER" ]]; then
      psql_admin -c "DROP DATABASE IF EXISTS ${RESTORE_DB};" >/dev/null
      echo "[restore] dropped ${RESTORE_DB} (marker verified)"
    fi
    ;;
  *)
    echo "usage: $0 backup|restore-check" >&2
    exit 2
    ;;
esac
