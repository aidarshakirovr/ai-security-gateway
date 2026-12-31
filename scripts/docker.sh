#!/usr/bin/env bash
# Docker доступен напрямую или через sudo -n (как на локальной машине разработки).
set -euo pipefail
if docker info >/dev/null 2>&1; then
  exec docker "$@"
else
  exec sudo -n docker "$@"
fi
