#!/usr/bin/env bash
# Проверка поставки: зависимости, секреты в коде и образ (раздел 15, п. 89).
# Ошибки не подавляются: ненулевой код любого сканера завершает проверку с ошибкой.
set -uo pipefail
cd "$(dirname "$0")/.."
OUT="../verification/supply-chain"
mkdir -p "$OUT"
BIN="/home/box/.local/bin"
rc=0

echo "== pip-audit (зависимости из uv.lock) =="
uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /tmp/aisg-reqs.txt >/dev/null 2>&1
if uvx pip-audit==2.7.3 -r /tmp/aisg-reqs.txt --no-deps --desc off > "$OUT/pip-audit.txt" 2>&1; then
  echo "pip-audit: PASS"
else
  echo "pip-audit: FAIL (см. $OUT/pip-audit.txt)"; rc=1
fi
tail -3 "$OUT/pip-audit.txt"

echo "== gitleaks (история git) =="
if "$BIN/gitleaks" detect --source . --redact --no-banner --exit-code 1 > "$OUT/gitleaks.txt" 2>&1; then
  echo "gitleaks: PASS"
else
  echo "gitleaks: FAIL"; rc=1
fi
tail -2 "$OUT/gitleaks.txt"

echo "== hadolint (Dockerfile) =="
if "$BIN/hadolint" --failure-threshold warning Dockerfile > "$OUT/hadolint.txt" 2>&1; then echo "hadolint: PASS"; else echo "hadolint: FAIL"; rc=1; fi
cat "$OUT/hadolint.txt"

echo "== actionlint (workflow) =="
if "$BIN/actionlint" .github/workflows/ci.yml > "$OUT/actionlint.txt" 2>&1; then echo "actionlint: PASS"; else echo "actionlint: FAIL"; rc=1; fi
cat "$OUT/actionlint.txt"

echo "== trivy image (HIGH,CRITICAL; без исправления не учитываются) =="
sudo -n docker build -q -t aisg-gateway-scan:local . >/dev/null
if sudo -n "$BIN/trivy" image --quiet --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 aisg-gateway-scan:local > "$OUT/trivy-image.txt" 2>&1; then
  echo "trivy: PASS"
else
  echo "trivy: FAIL"; rc=1
fi
grep -E "Total:|Report Summary|aisg-gateway" "$OUT/trivy-image.txt" | head -8

echo "== syft SBOM =="
sudo -n "$BIN/syft" aisg-gateway-scan:local -o cyclonedx-json="$OUT/sbom.cdx.json" -q && echo "sbom: written"

echo "supply-chain exit=$rc"
exit $rc
