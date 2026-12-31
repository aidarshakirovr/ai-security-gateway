#!/usr/bin/env bash
# Резервное копирование учебных политик и аудита и восстановление в пустую тестовую БД.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
set -a; source .env; set +a
PG_USER="${POSTGRES_USER:-aisg_app}"
SRC_DB="${POSTGRES_DB:-ai_gateway}"
BACKUP_DIR="${AISG_BACKUP_DIR:-../verification/backup}"
mkdir -p "$BACKUP_DIR"
COMPOSE=(bash "$PWD/scripts/docker.sh" compose)
psql_admin() { "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d postgres "$@"; }
psql_db() { local db="$1"; shift; "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$db" "$@"; }

TABLES="policy_versions policy_drafts audit_events"

snapshot() {
  local db="$1" t
  for t in $TABLES; do
    psql_db "$db" -tAc "SELECT '$t', count(*), coalesce(md5(string_agg(row_to_json(x)::text, ',' ORDER BY row_to_json(x)::text)), 'empty') FROM $t x;"
  done
  psql_db "$db" -tAc "SELECT version || ':' || is_active FROM policy_versions ORDER BY created_at_utc, version;"
}

control_decisions() {
  psql_db "$1" -tAc "SELECT coalesce(json_agg(content_yaml ORDER BY version), '[]'::json) FROM policy_versions WHERE is_active;" \
    | uv run --frozen --no-sync python scripts/verify_restored_policy.py
}

case "${1:-}" in
  backup)
    # Останавливать запись не требуется: при параллельной записи restore-check сообщит о расхождении.
    "${COMPOSE[@]}" exec -T postgres pg_dump -U "$PG_USER" -d "$SRC_DB" --format=custom \
      -t policy_versions -t policy_drafts -t audit_events > "$BACKUP_DIR/aisg_policies_audit.dump"
    echo "[backup] source snapshot:"
    snapshot "$SRC_DB" | tee "$BACKUP_DIR/source_snapshot.txt"
    control_decisions "$SRC_DB" > "$BACKUP_DIR/source_decisions.json"
    ;;
  restore-check)
    test -s "$BACKUP_DIR/aisg_policies_audit.dump"
    test -s "$BACKUP_DIR/source_snapshot.txt"
    test -s "$BACKUP_DIR/source_decisions.json"
    RUN_ID="$(date +%s)_$$"
    RESTORE_DB="aisg_restore_check_${RUN_ID}"
    MARKER="aisg-restore-check:${RUN_ID}"
    CREATED=0
    TEMP_DIR="$(mktemp -d)"
    cleanup() {
      if [[ "$CREATED" == 1 ]]; then
        local marker
        marker="$(psql_admin -tAc "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = '${RESTORE_DB}';" || true)"
        if [[ "$marker" == "$MARKER" ]]; then
          psql_admin -c "DROP DATABASE ${RESTORE_DB};" >/dev/null
          echo "[restore] dropped ${RESTORE_DB} (marker verified)"
        else
          echo "[restore] skipped dropping ${RESTORE_DB}: marker mismatch" >&2
        fi
      fi
      rm -rf -- "$TEMP_DIR"
    }
    trap cleanup EXIT

    psql_admin -c "CREATE DATABASE ${RESTORE_DB} TEMPLATE template0;" >/dev/null
    psql_admin -c "COMMENT ON DATABASE ${RESTORE_DB} IS '${MARKER}';" >/dev/null
    CREATED=1
    initial="$(psql_db "$RESTORE_DB" -tAc "SELECT count(*) FROM information_schema.tables WHERE table_schema='public';")"
    test "$initial" = 0
    echo "[restore] created empty database ${RESTORE_DB}"

    "${COMPOSE[@]}" run --rm --no-deps -T \
      -e DATABASE_URL="postgresql+asyncpg://${PG_USER}:${POSTGRES_PASSWORD}@postgres:5432/${RESTORE_DB}" \
      gateway-sim /app/.venv/bin/alembic upgrade head </dev/null
    "${COMPOSE[@]}" exec -T postgres pg_restore -U "$PG_USER" -d "$RESTORE_DB" \
      --data-only --no-owner --exit-on-error --single-transaction \
      < "$BACKUP_DIR/aisg_policies_audit.dump"

    echo "[restore] restored snapshot:"
    snapshot "$RESTORE_DB" | tee "$TEMP_DIR/restored.txt"
    snapshot "$SRC_DB" > "$TEMP_DIR/source.txt"
    diff -u "$BACKUP_DIR/source_snapshot.txt" "$TEMP_DIR/restored.txt"
    diff -u "$TEMP_DIR/source.txt" "$TEMP_DIR/restored.txt"

    control_decisions "$RESTORE_DB" > "$TEMP_DIR/decisions.json"
    control_decisions "$SRC_DB" > "$TEMP_DIR/source_decisions.json"
    diff -u "$BACKUP_DIR/source_decisions.json" "$TEMP_DIR/decisions.json"
    diff -u "$TEMP_DIR/source_decisions.json" "$TEMP_DIR/decisions.json"
    echo "[restore] control decisions:"
    cat "$TEMP_DIR/decisions.json"
    echo "[restore] PASS: версии политик, содержимое таблиц и контрольные решения совпадают"
    ;;
  *)
    echo "usage: $0 backup|restore-check" >&2
    exit 2
    ;;
esac
