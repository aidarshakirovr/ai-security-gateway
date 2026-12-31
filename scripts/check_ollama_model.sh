#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
DOCKER=(bash "$PWD/scripts/docker.sh")
MODEL_NAME="$(sed -n 's#^[[:space:]]*model:[[:space:]]*ollama_chat/\([[:alnum:]_.-]*:[[:alnum:]_.-]*\)[[:space:]]*$#\1#p' config/litellm/config.yaml)"
if [[ ! "$MODEL_NAME" =~ ^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$ ]]; then
  echo "Не удалось определить локальную модель из config/litellm/config.yaml" >&2
  exit 1
fi
VOLUME_NAME="aisg_aisg_ollama_data"
MANIFEST="/root/.ollama/models/manifests/registry.ollama.ai/library/${MODEL_NAME%%:*}/${MODEL_NAME#*:}"

echo "Проверка наличия весов модели ${MODEL_NAME} в томе ${VOLUME_NAME}..."
if "${DOCKER[@]}" volume inspect "$VOLUME_NAME" >/dev/null 2>&1 &&
   "${DOCKER[@]}" run --rm -v "${VOLUME_NAME}:/root/.ollama:ro" --entrypoint /bin/sh ollama/ollama:0.5.7 -c 'test -s "$1"' sh "$MANIFEST"; then
  echo "OK: веса модели ${MODEL_NAME} уже загружены локально."
  exit 0
fi

echo "Веса модели ${MODEL_NAME} не найдены. Загрузите их командой make model-pull."
exit 1
