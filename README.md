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

```bash
uv sync
uv run python scripts/init_env.py
uv run pytest
```
