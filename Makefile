# AI Security Gateway — команды воспроизводимой сборки (раздел 15).
# Остановка стенда (make down) НЕ удаляет тома: данные PostgreSQL и Ollama сохраняются.

COMPOSE := bash scripts/docker.sh compose
SIM := $(COMPOSE) --profile sim
OPS := $(COMPOSE) --profile sim --profile ops
LOCAL := $(COMPOSE) --profile local
EVIDENCE := ../verification
SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -c
RUN_ID ?= $(shell date +%s)-$$$$

.PHONY: setup up up-ops up-local migrate test test-unit test-integration demo demo-local down \
        supply-chain backup restore-check model-pull

setup:
	uv sync --frozen
	uv run python scripts/init_env.py
	@echo "Готово. Требования: Docker + Compose v2, Python 3.12, uv; память: ~2 ГБ (sim), ~3 ГБ (sim+ops), ~6 ГБ (local с Ollama)."

migrate:
	$(SIM) build gateway-sim
	$(SIM) run --rm --no-deps gateway-sim /app/.venv/bin/alembic upgrade head

up:
	$(SIM) up -d --build --wait postgres keycloak mcp-tickets
	$(MAKE) migrate
	$(SIM) up -d --build --wait gateway-sim
	@curl -fsS http://127.0.0.1:28000/health/ready && echo

up-ops: up
	$(OPS) up -d --wait prometheus grafana
	@echo "Grafana: http://127.0.0.1:23000 (логин admin, пароль GRAFANA_ADMIN_PASSWORD из .env)"

model-pull:
	bash scripts/pull_ollama_model.sh

up-local:
	bash scripts/check_ollama_model.sh
	$(LOCAL) up -d --build --wait postgres keycloak mcp-tickets ollama litellm
	$(LOCAL) build gateway-local
	$(LOCAL) run --rm --no-deps gateway-local /app/.venv/bin/alembic upgrade head
	$(LOCAL) up -d --build --wait gateway-local

test: test-unit test-integration

test-unit:
	mkdir -p $(EVIDENCE)/reports
	uv run ruff check src tests
	uv run mypy src
	uv run pytest -v --junitxml=$(EVIDENCE)/reports/pytest-unit.xml

test-integration:
	mkdir -p $(EVIDENCE)/reports
	AISG_TEST_RUN_ID=$(RUN_ID) bash scripts/test_isolated.sh

demo:
	mkdir -p $(EVIDENCE)
	uv run python scripts/demo.py --profile sim | tee $(EVIDENCE)/demo-sim.txt

demo-local:
	mkdir -p $(EVIDENCE)
	uv run python scripts/demo.py --profile local | tee $(EVIDENCE)/demo-local.txt

down:
	$(COMPOSE) --profile sim --profile local --profile ops stop
	@echo "Стенд остановлен; тома данных сохранены."

supply-chain:
	bash scripts/supply_chain_check.sh

backup:
	bash scripts/backup_restore.sh backup

restore-check:
	bash scripts/backup_restore.sh restore-check
