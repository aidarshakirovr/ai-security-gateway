# AI Security Gateway

Локальный шлюз безопасности на Python (FastAPI) для контролируемого доступа сотрудников к локальной языковой модели (LiteLLM + Ollama) и MCP-инструментам.

## Поддерживаемая часть формата API (`POST /v1/chat/completions`)

Шлюз реализует строго ограниченное подмножество OpenAI Chat Completions API:

- **Разрешённые поля запроса:**
  - `model` (`string`, только разрешённый локальный псевдоним, например `local-chat`);
  - `messages` (`list[{role, content}]`, роли только `user` и `assistant`, содержимое только плоский текст `string`);
  - `stream` (`false`, потоковая передача запрещена).
- **Системная инструкция** задаётся исключительно на стороне сервера (роль `system` от клиента отклоняется с кодом `422`).
- **Запрещено контрактом (`422`):** неизвестные поля, вложения/мультимодальный контент, пользовательские `tools`/`functions`, произвольные URL (`http://`, `https://`, `ftp://`, `file://`, `data:`, `javascript:`, `www.`) в любом сообщении истории.
- **Лимиты и коды ошибок (без эха входного текста, с `code` и `request_id`):**
  - `413 PAYLOAD_TOO_LARGE` — превышен лимит байтов тела запроса (проверяется до разбора JSON, по умолчанию 32 КБ);
  - `422 INVALID_SCHEMA` / `TOO_MANY_MESSAGES` / `MESSAGE_TOO_LONG` / `URL_NOT_ALLOWED` — нарушение схемы или лимитов диалога;
  - `401` — отсутствует, истёк или недействителен access token (ID token отклоняется);
  - `403` — запрет RBAC, модели или политики безопасности;
  - `429 RATE_LIMIT_EXCEEDED` + заголовок `Retry-After` — исчерпана атомарная минутная квота (10 запросов/мин на пользователя и модель в PostgreSQL);
  - `504 MODEL_TIMEOUT` — превышен тайм-аут ответа модели (без автоматических повторов).

## Стек

- Python 3.12+ / FastAPI / Pydantic v2
- Keycloak 26 (OIDC Authorization Code + PKCE S256, JWKS RS256)
- PostgreSQL 16 + SQLAlchemy + Alembic
- LiteLLM + Ollama (локальный псевдоним `local-chat`)
- Docker Compose (проект `aisg`, изолированные внутренние сети)
- pytest, Ruff, mypy

## Быстрый старт

Требования: Linux, Docker Engine + Docker Compose v2, Python 3.12, uv. Память: около 2 ГБ для профиля `sim`, около 3 ГБ для `sim` + `ops` (Prometheus, Grafana), около 6 ГБ для профиля `local` с Ollama (`qwen2.5:0.5b`). Облачные ключи моделей не нужны.

```bash
make setup       # uv sync --frozen + генерация локального .env со случайными паролями
make up          # профиль sim: PostgreSQL, Keycloak, MCP, шлюз с имитатором; миграции Alembic
make up-ops      # дополнительно Prometheus и Grafana (http://127.0.0.1:23000)
make test        # ruff, mypy, pytest + интеграционные тесты на одноразовой БД
make demo        # демонстрационный сценарий на синтетических данных
make demo-local  # тот же сценарий с реальной локальной моделью (make up-local)
make down        # остановка стенда без удаления томов (данные сохраняются)
```

Порты только на `127.0.0.1`: шлюз `28000`, Keycloak `28080`, Grafana `23000`. Метрики Prometheus (`9100`) доступны только во внутренней сети `aisg-ops-net`.

Проверка поставки: `make supply-chain` (pip-audit, gitleaks, hadolint, actionlint, Trivy, SBOM Syft). Единственное исключение описано в `docs/supply_chain.md`.
