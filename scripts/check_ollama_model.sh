#!/usr/bin/env bash
set -euo pipefail

MODEL_NAME="${OLLAMA_MODEL_NAME:-qwen2.5:1.5b}"
VOLUME_NAME="aisg_aisg_ollama_data"

echo "Проверка наличия весов модели ${MODEL_NAME} в томе ${VOLUME_NAME}..."
if sudo -n docker run --rm -v "${VOLUME_NAME}:/root/.ollama" ollama/ollama:0.5.7 list | grep -q "${MODEL_NAME}"; then
  echo "OK: веса модели ${MODEL_NAME} уже загружены локально."
  exit 0
fi

echo "Веса модели ${MODEL_NAME} не найдены."
echo "Для предварительной загрузки (одноразовый контейнер с доступом к сети, до запуска изолированного стенда):"
echo "  sudo -n docker run --rm -v ${VOLUME_NAME}:/root/.ollama --entrypoint /bin/sh ollama/ollama:0.5.7 -c 'ollama serve & sleep 3 && ollama pull ${MODEL_NAME}'"
exit 1
