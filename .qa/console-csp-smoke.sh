#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/.qa/console-smoke-lib.sh"
cd "$ROOT"

BIN="${BIN:?set BIN to the galaxy-console binary}"
DIST="${DIST:-$ROOT/sensor/console/web/dist}"
CFG_SOURCE="${CFG_SOURCE:-$ROOT/sensor/interface/deploy/collector.yaml.example}"
TOKEN="${TOKEN:-ci-console-token}"
PORT="${PORT:-18083}"

console_qa_require_tools
console_qa_init_work

if ! DIST="$(console_qa_resolve_dist "$DIST")"; then
  echo "missing built frontend index.html under $DIST" >&2
  exit 1
fi

if [ ! -f "$DIST/index.html" ]; then
  echo "missing built frontend at $DIST/index.html" >&2
  exit 1
fi

CFG="$WORK/collector.yaml"
cp "$CFG_SOURCE" "$CFG"
chmod 0640 "$CFG"

cleanup_csp() {
  local status=$?
  console_qa_copy_evidence csp
  if [ "${CONSOLE_STOP_FORCED:-0}" = "1" ]; then
    printf 'forced-kill\n' >"$EVIDENCE/shutdown-forced"
  fi
  if [ -f "$WORK/csp-header.txt" ]; then
    cp "$WORK/csp-header.txt" "$EVIDENCE/csp-header.txt" 2>/dev/null || true
  fi
  if [ -f "$WORK/csp-hashes.txt" ]; then
    cp "$WORK/csp-hashes.txt" "$EVIDENCE/csp-hashes.txt" 2>/dev/null || true
  fi
  console_qa_cleanup
  exit "$status"
}
trap cleanup_csp EXIT

echo "== CSP header =="
console_qa_start "$BIN" "$CFG" --collector-bin "$WORK/missing-collector"

code=$(console_qa_http GET / "$TOKEN" "" "$WORK/index.html" "$WORK/headers")
console_qa_assert_code "$code" 200 "CSP index request"
console_qa_assert_contains 'id="root"' "$WORK/index.html" "CSP index root"

python3 - "$WORK/headers" >"$WORK/csp-header.txt" <<'PY'
import sys

headers = open(sys.argv[1], encoding="latin-1").read().splitlines()
for line in headers:
    if line.lower().startswith("content-security-policy:"):
        print(line.split(":", 1)[1].strip())
        break
else:
    raise SystemExit("missing Content-Security-Policy header")
PY
test -s "$WORK/csp-header.txt"
grep -Fq "script-src 'self' 'sha256-" "$WORK/csp-header.txt"
if grep -Fq "script-src 'self' 'unsafe-inline'" "$WORK/csp-header.txt"; then
  echo "FAIL: script-src allows unsafe-inline" >&2
  exit 1
fi
grep -Fq "style-src 'self' 'unsafe-inline'" "$WORK/csp-header.txt"
grep -Fq "frame-ancestors 'none'" "$WORK/csp-header.txt"

python3 - "$DIST/index.html" "$WORK/csp-hashes.txt" <<'PY'
import base64
import hashlib
import re
import sys

html = open(sys.argv[1], encoding="utf-8").read()
hashes = []
for match in re.finditer(r"<script\b([^>]*)>(.*?)</script\s*>", html, re.I | re.S):
    if re.search(r"\bsrc\s*=", match.group(1), re.I):
        continue
    body = match.group(2).replace("\r\n", "\n").replace("\r", "\n")
    digest = hashlib.sha256(body.encode("utf-8")).digest()
    hashes.append("'sha256-" + base64.b64encode(digest).decode("ascii") + "'")
with open(sys.argv[2], "w", encoding="utf-8") as target:
    target.write("\n".join(hashes))
    if hashes:
        target.write("\n")
PY

if [ -s "$WORK/csp-hashes.txt" ]; then
  while IFS= read -r hash; do
    grep -Fq "$hash" "$WORK/csp-header.txt" || {
      echo "FAIL: CSP is missing inline script hash $hash" >&2
      exit 1
    }
  done <"$WORK/csp-hashes.txt"
else
  if grep -Fq "sha256-" "$WORK/csp-header.txt"; then
    echo "FAIL: CSP has an inline script hash but dist has no inline script" >&2
    exit 1
  fi
fi

if [ "${RUN_PLAYWRIGHT:-1}" = "1" ]; then
  echo "== CSP browser verification =="
  (
    cd "$ROOT/.qa/console-e2e"
    CSP_BASE_URL="http://127.0.0.1:$PORT" \
      CSP_TOKEN="$TOKEN" \
      npm exec -- playwright test tests/csp.spec.ts --reporter=list,html
  )
fi

echo "CSP smoke passed"
