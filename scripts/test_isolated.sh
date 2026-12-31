#!/usr/bin/env bash
# Одноразовая тестовая БД с отдельной ролью для интеграционных тестов (раздел 15, п. 87).
# Перед очисткой проверяется принадлежность ресурсов текущему прогону (маркер aisg-run:<RUN_ID>).
# Пользовательские тома и основная БД ai_gateway не затрагиваются.
set -euo pipefail

cd "$(dirname "$0")/.."
RUN_ID="${AISG_TEST_RUN_ID:-$(date +%s)-$$}"
SAFE_ID="$(printf '%s' "$RUN_ID" | tr -c 'a-zA-Z0-9' '_' | tr 'A-Z' 'a-z' | cut -c1-32)"
TEST_DB="aisg_test_${SAFE_ID}"
TEST_ROLE="aisg_test_role_${SAFE_ID}"
MARKER="aisg-run:${RUN_ID}"
EVIDENCE="../verification/reports"
mkdir -p "$EVIDENCE"

set -a; source .env; set +a
PG_USER="${POSTGRES_USER:-aisg_app}"
COMPOSE=(bash "$PWD/scripts/docker.sh" compose)

"${COMPOSE[@]}" up -d --wait postgres >/dev/null
psql_admin() { "${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d postgres "$@"; }

TEST_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
psql_admin -c "CREATE ROLE ${TEST_ROLE} LOGIN PASSWORD '${TEST_PASSWORD}';" >/dev/null
psql_admin -c "COMMENT ON ROLE ${TEST_ROLE} IS '${MARKER}';" >/dev/null
psql_admin -c "CREATE DATABASE ${TEST_DB} OWNER ${TEST_ROLE};" >/dev/null
psql_admin -c "COMMENT ON DATABASE ${TEST_DB} IS '${MARKER}';" >/dev/null
echo "[isolated] created ${TEST_DB} owner=${TEST_ROLE} marker=${MARKER}"

cleanup() {
  local db_marker role_marker
  db_marker="$(psql_admin -tAc "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = '${TEST_DB}';" || true)"
  role_marker="$(psql_admin -tAc "SELECT shobj_description(oid, 'pg_authid') FROM pg_authid WHERE rolname = '${TEST_ROLE}';" || true)"
  if [[ "$db_marker" == "$MARKER" ]]; then
    psql_admin -c "DROP DATABASE IF EXISTS ${TEST_DB};" >/dev/null
    echo "[isolated] dropped ${TEST_DB} (marker verified)"
  else
    echo "[isolated] SKIP drop ${TEST_DB}: marker mismatch ('${db_marker}')" >&2
  fi
  if [[ "$role_marker" == "$MARKER" ]]; then
    psql_admin -c "DROP ROLE IF EXISTS ${TEST_ROLE};" >/dev/null
    echo "[isolated] dropped role ${TEST_ROLE} (marker verified)"
  else
    echo "[isolated] SKIP drop role ${TEST_ROLE}: marker mismatch ('${role_marker}')" >&2
  fi
}
trap cleanup EXIT

"${COMPOSE[@]}" build gateway-sim >/dev/null
"${COMPOSE[@]}" run --rm --no-deps \
  -e DATABASE_URL="postgresql+asyncpg://${TEST_ROLE}:${TEST_PASSWORD}@postgres:5432/${TEST_DB}" \
  -e AISG_TEST_DATABASE_URL="postgresql+asyncpg://${TEST_ROLE}:${TEST_PASSWORD}@postgres:5432/${TEST_DB}" \
  -e AISG_TEST_RUN_ID="${RUN_ID}" \
  -v "$PWD:/work:ro" \
  -v "$PWD/.venv:/work/.venv" \
  -v "$(cd .. && pwd)/verification:/evidence" \
  -w /work \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e PYTHONPATH="/work/src:/work/.venv/lib/python3.12/site-packages" \
  gateway-sim sh -c "/app/.venv/bin/python -m alembic upgrade head && /app/.venv/bin/python -m pytest -v -p no:cacheprovider tests/integration --junitxml=/evidence/reports/pytest-integration.xml"
