FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_SYSTEM_PYTHON=1

RUN groupadd --gid 10001 aisg \
    && useradd --uid 10001 --gid aisg --shell /usr/sbin/nologin --create-home aisg

WORKDIR /app

RUN pip install --no-cache-dir uv==0.6.10

COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY config ./config
COPY alembic.ini ./
COPY alembic ./alembic

RUN uv sync --frozen --no-dev --no-editable \
    && pip uninstall -y uv \
    && chown -R aisg:aisg /app

USER 10001:10001

EXPOSE 8000

CMD ["/app/.venv/bin/uvicorn", "ai_security_gateway.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
