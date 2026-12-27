# Доказательства защиты этапа MVP (разделы 01–09)

Дата проверки: 27 декабря 2026 (Europe/Moscow, UTC+3).
Ветка: `main` (локальный репозиторий, без публикации).
Автоматические проверки: `uv run pytest -v` (41 passed), `uv run ruff check src tests` (0 ошибок), `uv run mypy src` (0 ошибок).

## 1. Сводная таблица приёмки с имитатором (изолированные тесты на 1 запрос)

Источник: `tests/test_09_security_proofs.py`, `verification/section-09-sim.txt`.

| Сценарий | Ожидание | Факт | Вызовы адаптера | Статус |
| --- | --- | --- | --- | --- |
| Обычный текст | HTTP 200, совпадение текста у имитатора | HTTP 200, точное совпадение `local-chat` и текста | 1 | PASS |
| Вымышленный email (`test@example.invalid`) и телефон | HTTP 200, модель видит только `[EMAIL]` и `[PHONE]` | HTTP 200, точное совпадение JSON, исходных значений нет | 1 | PASS |
| Секрет во входных данных | HTTP 403 `SECRET_DETECTED`, отказ до модели | HTTP 403 `SECRET_DETECTED`, фрагмент не отражён | 0 | PASS |
| Секрет в ответе модели | HTTP 403 `OUTPUT_BLOCKED`, ни один фрагмент не выдан | HTTP 403 `OUTPUT_BLOCKED`, ни начало, ни хвост не выданы | 1 | PASS |
| Чужая роль (`auditor`) или запрещённая модель (`external-cloud`) | HTTP 403, серверное правило | HTTP 403 (`ROLE_MODEL_FORBIDDEN` / `MODEL_NOT_ALLOWED`) | 0 | PASS |
| Истекший токен | HTTP 401, остановка до маршрутизации | HTTP 401 `AUTH_REQUIRED` | 0 | PASS |
| Квота исчерпана (11-й запрос за минуту) | HTTP 429 + заголовок `Retry-After` | HTTP 429 `RATE_LIMIT_EXCEEDED`, `Retry-After` присутствует | 0 (на заблокированном запросе) | PASS |
| Сбой анализатора на входе (правила не загружены / тайм-аут) | HTTP 503, нет резервного маршрута без проверок | HTTP 503 (`SECURITY_INSPECTOR_UNAVAILABLE` / `TIMEOUT`) | 0 | PASS |
| Неверный формат ответа модели | HTTP 502 `INVALID_MODEL_RESPONSE`, без сырого ответа | HTTP 502 `INVALID_MODEL_RESPONSE`, сырых данных нет | 1 | PASS |
| Тайм-аут модели | HTTP 504 `MODEL_TIMEOUT`, без ответа клиента | HTTP 504 `MODEL_TIMEOUT`, текст ответа не выдан | 1 | PASS |
| Проверка журналов на маркер (`AISG_SECTION09_CANARY_774129`) | 0 совпадений (успех, отказы, исключение адаптера) | 0 совпадений в логах и событиях аудита | — | PASS |

## 2. Реальный локальный запуск (Keycloak + PostgreSQL 16 + LiteLLM + Ollama `qwen2.5:0.5b`)

Профиль Docker Compose: `aisg --profile local` (`aisg-db-net` и `aisg-model-net` с `internal: true`).
Источник: `verification/section-09-live-local.txt`.

| Сценарий | Ожидание | Факт | Вызовы модели | Статус |
| --- | --- | --- | --- | --- |
| Готовность стенда `/health/ready` | HTTP 200, все зависимости `ok` | HTTP 200 (`policy`, `database`, `auth_jwks`, `model_backend` = `ok`) | — | PASS |
| Обычный текст (`Ollama qwen2.5:0.5b`) | HTTP 200, ответ локальной модели | HTTP 200, ответ `'ОК'` через LiteLLM → Ollama | 1 | PASS |
| Вымышленный email (`test@example.invalid`) | HTTP 200, без утечки исходного email | HTTP 200, адрес не попал в ответ, логи и БД | 1 | PASS |
| Секрет во входных данных | HTTP 403 `SECRET_DETECTED` | HTTP 403 `SECRET_DETECTED` | 0 | PASS |
| Чужая роль (`demo-auditor`) | HTTP 403 `ROLE_MODEL_FORBIDDEN` | HTTP 403 `ROLE_MODEL_FORBIDDEN` | 0 | PASS |
| Запрещённая модель (`external-cloud`) | HTTP 403 `MODEL_NOT_ALLOWED` | HTTP 403 `MODEL_NOT_ALLOWED` | 0 | PASS |
| Недействительный токен | HTTP 401 | HTTP 401 | 0 | PASS |
| Чтение аудита (`/api/v1/audit/events`, `demo-auditor`) | HTTP 200, события из PostgreSQL | HTTP 200, `count=9` | — | PASS |
| Разделение ролей БД (`0002_audit_roles`) | `writer=INSERT`, `reader=SELECT`, `retention=SELECT,DELETE` | Подтверждено по `information_schema.role_table_grants` | — | PASS |
| Утечка маркера (`AISG_LIVE_CANARY_883921`), email и секрета | 0 совпадений в логах 4 контейнеров и `postgres.audit_events` | 0 совпадений (`gateway-local`, `litellm`, `ollama`, `postgres`, БД) | — | PASS |

Причины пропусков: **пропусков нет** — все сценарии с имитатором и с локальной моделью выполнены полностью.
