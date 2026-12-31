# AI Security Gateway

[Быстрый старт](#быстрый-старт) · [Локальная проверка](FINAL_REPORT.md) · [CI](https://github.com/aidarshakirovr/ai-security-gateway/actions)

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

- Python 3.12–3.13 / FastAPI / Pydantic v2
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
make model-pull   # одноразовая загрузка весов локальной модели, если их ещё нет
make up-local    # запуск с реальной локальной моделью (сначала make down, если запущен sim)
make demo-local  # тот же сценарий с реальной локальной моделью
make backup      # резервная копия политик, черновиков и аудита
make restore-check # восстановление в новую пустую БД и сравнение
make down        # остановка стенда без удаления томов (данные сохраняются)
```

Порты только на `127.0.0.1`: шлюз `28000`, Keycloak `28080`, Grafana `23000`. Метрики Prometheus (`9100`) доступны только во внутренней сети `aisg-ops-net`.

Проверка поставки: `make supply-chain` (pip-audit, gitleaks, hadolint, actionlint, Trivy, SBOM Syft). Единственное исключение описано в `docs/supply_chain.md`.

Docker используется напрямую, если текущий пользователь имеет к нему доступ, иначе через `sudo -n`. Для `make supply-chain` нужны uv и установленные в `PATH` утилиты gitleaks, hadolint, actionlint, Trivy и Syft.

## Архитектура и поток запроса

```mermaid
flowchart LR
  C[Клиент] -->|JWT RS256| GW[FastAPI шлюз]
  GW -->|JWKS| KC[Keycloak 26]
  GW --> Q[Квоты и аудит PostgreSQL 16]
  GW -->|чистый запрос| M[Имитатор или LiteLLM -> Ollama]
  GW -->|сервисный токен| MCP[MCP-сервер заявок]
  P[Prometheus] -->|внутренняя сеть| GW
  G[Grafana] --> P
  G --> Q
```

1. Проверка JWT по JWKS (alg, iss, aud, exp, nbf) и RBAC; при сбое JWKS — отказ 503.
2. Проверка размера запроса до разбора JSON, затем проверка схемы и атомарная минутная квота в PostgreSQL.
3. Нормализация Unicode, блокировка секретов, маскирование email и телефона, повторная проверка чистого запроса.
4. Вызов модели только с очищенным запросом; проверка недоверенного ответа.
5. Запись allow-listed событий аудита до и после вызова модели; при недоступности аудита — отказ.

## Границы доверия

- Внешние порты только на `127.0.0.1`: шлюз `28000`, Keycloak `28080`, Grafana `23000`.
- PostgreSQL, LiteLLM, Ollama, MCP и метрики `9100` находятся во внутренних сетях без публикации портов.
- Клиент не задаёт system prompt, URL модели, ключи и роли; роли берутся только из проверенного токена.
- Ответ модели и результат MCP считаются недоверенными данными.

## Версия модели

Локальная модель: Ollama `qwen2.5:0.5b` через LiteLLM (задаётся в `config/litellm/config.yaml`), единственный псевдоним `local-chat`. Профиль `sim` использует детерминированный имитатор.

## Матрица прав

| Роль | Чат | MCP tickets.read | MCP tickets.create_draft | Журнал аудита | Управление политиками |
| --- | --- | --- | --- | --- | --- |
| employee | да (local-chat) | да, только свои заявки | да, после подтверждения | нет | нет |
| auditor | нет | нет | нет | да | нет |
| admin | нет | нет | нет | нет | да |

## Веб-панель

`http://127.0.0.1:28000/ui/login` — вход по access token Keycloak. `auditor` видит обзор и журнал, `admin` — обзор и политики (черновик, сравнение, публикация, откат).

## Демонстрация за три минуты

```bash
make setup && make up-ops
make demo
```

Сценарий показывает обычный запрос, замену email, блокировку секрета, запрет чужой заявки и подтверждение черновика, затем открывает показатели и журнал. Команды повтора: `make demo`, `make backup`, `make restore-check`.

## Известные ограничения

- Поддерживается только текстовый нестриминговый формат `POST /v1/chat/completions`.
- Детекция секретов и ПДн основана на правилах и не гарантирует обнаружение всех вариантов.
- Сессия веб-панели создаётся по вставленному access token; полный браузерный OIDC-редирект не реализован.
- После публикации прошёл [GitHub Actions · 5d6c65d](https://github.com/aidarshakirovr/ai-security-gateway/actions/runs/52984398658).

## Проверка утверждений и результаты

```bash
make test
uv run pytest -v tests/test_09_security_proofs.py tests/test_08_audit_logging.py tests/test_16_static_delivery.py
make demo
make backup && make restore-check
```

| Утверждение | Как проверить |
| --- | --- |
| Запрещённый запрос не доходит до модели | `tests/test_09_security_proofs.py::test_02_denials_before_model_produce_zero_calls` |
| Разрешённый запрос вызывает модель | `tests/test_09_security_proofs.py::test_01_allowed_request_positive_control` |
| Исходные данные не попадают в журналы | `tests/test_08_audit_logging.py::test_unique_marker_never_leaks_into_logs_audit_or_error_responses`, шаг 7 в `make demo` |
| Чужую заявку нельзя прочитать, а повторное подтверждение не создаёт второй черновик | `tests/test_10_mcp_access.py`, `tests/test_11_mcp_confirmation.py`, шаги 4 и 5 в `make demo` |
| Панель и её стили доступны | `tests/test_16_static_delivery.py` |
| Политики и аудит восстанавливаются из резервной копии | `make backup && make restore-check` |

Сохранённые результаты локальных тестов: [основной набор](docs/verification/pytest-unit.xml), [интеграционные тесты PostgreSQL](docs/verification/pytest-integration.xml). Локальные результаты и состояние удалённого CI разделены в [итоговом отчёте](FINAL_REPORT.md).

Порядок демонстрации на три минуты: около минуты на запуск `make demo`, затем около минуты на просмотр обзора под пользователем `auditor`, остальное время на поиск заблокированного запроса в журнале аудита (фильтр `SECRET_DETECTED`).

Скриншоты панели на синтетических данных, сделанные 27 декабря 2026 года:

![Обзор безопасности](docs/screenshots/overview.png)
![Журнал аудита](docs/screenshots/audit.png)
![Управление политиками](docs/screenshots/policies.png)
