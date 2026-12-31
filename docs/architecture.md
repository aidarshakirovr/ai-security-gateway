# Архитектура AI Security Gateway

## Поток обработки запроса

```
Клиент (браузер / API)
   │  HTTPS / localhost (127.0.0.1:28000)
   ▼
FastAPI Gateway (src/ai_security_gateway)
   ├─ auth/       — проверка JWT по JWKS (Keycloak, RS256, iss, aud, exp, nbf) и RBAC
   ├─ api/        — валидация контракта API, лимиты тела до разбора JSON
   ├─ quota/      — атомарный учёт квот в PostgreSQL (10 req/min на user+model)
   ├─ policy/     — выбор версионированной политики по роли и псевдониму модели
   ├─ security/   — нормализация Unicode, блокировка секретов, маскирование ПДн ([EMAIL], [PHONE]), чистый объект
   ├─ adapters/   — вызов имитатора (профиль sim) или LiteLLM → Ollama (профиль local, псевдоним local-chat)
   └─ audit/      — запись структурированных метаданных без текстов диалогов и секретов
```

## Сетевая изоляция (Docker Compose, проект `aisg`)

- `aisg-edge-net`: шлюз (`127.0.0.1:28000`) и Keycloak (`127.0.0.1:28080`).
- `aisg-db-net` (`internal: true`): PostgreSQL 16 (без публикации порта наружу).
- `aisg-model-net` (`internal: true`): LiteLLM и Ollama (без выхода в интернет и без публикации портов).
- Облачные маршруты и телеметрия в LiteLLM и Ollama отключены.

## Предварительная загрузка весов Ollama

Перед запуском профиля `local` веса модели `qwen2.5:0.5b` (псевдоним `local-chat`) загружаются в Docker-том `aisg_aisg_ollama_data` и проверяются скриптом `scripts/check_ollama_model.sh`. Во время работы стенда контейнер `ollama` находится в сети `internal: true`.
