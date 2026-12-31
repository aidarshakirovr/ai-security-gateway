#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if bash scripts/check_ollama_model.sh; then exit 0; fi
MODEL_NAME="$(sed -n 's#^[[:space:]]*model:[[:space:]]*ollama_chat/\([^[:space:]]*\).*#\1#p' config/litellm/config.yaml)"
[[ "$MODEL_NAME" =~ ^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$ ]]
bash scripts/docker.sh run --rm -v aisg_aisg_ollama_data:/root/.ollama --entrypoint /bin/sh ollama/ollama:0.5.7 -c '
  ollama serve >/tmp/ollama.log 2>&1 &
  server=$!
  trap "kill $server 2>/dev/null || true" EXIT
  for i in $(seq 1 30); do
    if ollama list >/dev/null 2>&1; then break; fi
    sleep 1
  done
  ollama pull "$1"
' sh "$MODEL_NAME"
bash scripts/check_ollama_model.sh
