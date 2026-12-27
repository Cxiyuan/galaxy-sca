#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/.qa/console-smoke-lib.sh"
cd "$ROOT"

BIN="${BIN:?set BIN to the galaxy-console binary}"
CFG_SOURCE="${CFG_SOURCE:-$ROOT/sensor/interface/deploy/collector.yaml.example}"
TOKEN="${TOKEN:-ci-console-token}"
PORT="${PORT:-18082}"

console_qa_require_tools
console_qa_init_work

CFG="$WORK/collector.yaml"
cp "$CFG_SOURCE" "$CFG"
chmod 0640 "$CFG"

cleanup_binary() {
  local status=$?
  console_qa_copy_evidence binary
  for name in version help file empty-listen empty-config missing-token bogus index.html assets; do
    if [ -f "$WORK/$name" ]; then
      cp "$WORK/$name" "$EVIDENCE/$name" 2>/dev/null || true
    fi
  done
  if [ -f "$WORK/asset.body" ]; then
    cp "$WORK/asset.body" "$EVIDENCE/asset.body" 2>/dev/null || true
  fi
  if [ -f "$WORK/asset.headers" ]; then
    cp "$WORK/asset.headers" "$EVIDENCE/asset.headers" 2>/dev/null || true
  fi
  console_qa_cleanup
  exit "$status"
}
trap cleanup_binary EXIT

echo "== binary flags =="
"$BIN" --version >"$WORK/version" 2>&1
console_qa_assert_contains "galaxy-console " "$WORK/version" "version output"

"$BIN" --help >"$WORK/help" 2>&1
console_qa_assert_contains "Usage of galaxy-console:" "$WORK/help" "help output"

if "$BIN" --listen "" >"$WORK/empty-listen" 2>&1; then
  echo "FAIL: empty --listen should exit 2" >&2
  exit 1
else
  test "$?" = 2
fi

if "$BIN" --config "" >"$WORK/empty-config" 2>&1; then
  echo "FAIL: empty --config should exit 2" >&2
  exit 1
else
  test "$?" = 2
fi

if "$BIN" --token-file "$WORK/missing-token" >"$WORK/missing-token.log" 2>&1; then
  echo "FAIL: missing token file should exit 2" >&2
  exit 1
else
  test "$?" = 2
fi

if "$BIN" --bogus >"$WORK/bogus" 2>&1; then
  echo "FAIL: unknown flag should exit 2" >&2
  exit 1
else
  test "$?" = 2
fi

if command -v file >/dev/null 2>&1; then
  file "$BIN" | tee "$WORK/file"
fi

echo "== embedded frontend and health =="
console_qa_start "$BIN" "$CFG" --read-only --collector-bin "$WORK/missing-collector"

code=$(console_qa_http GET /healthz "" "")
console_qa_assert_code "$code" 200 "binary healthz"
test "$(cat "$BODY")" = "ok"

code=$(console_qa_http GET /api/v1/health "" "")
console_qa_assert_code "$code" 200 "binary health"
console_qa_assert_json '.status == "ok" and (.version | length > 0)' "binary health payload"

code=$(console_qa_http GET / "$TOKEN" "")
console_qa_assert_code "$code" 200 "binary index"
console_qa_assert_contains 'id="root"' "$BODY" "embedded root element"
cp "$BODY" "$WORK/index.html"

python3 - "$WORK/index.html" "$WORK/assets" <<'PY'
import re
import sys

html = open(sys.argv[1], encoding="utf-8").read()
assets = []
for path in re.findall(r'(?:src|href)="([^"]+)"', html):
    if path.startswith("/assets/"):
        assets.append(path)
if not assets:
    raise SystemExit("no /assets/ references in built index.html")
with open(sys.argv[2], "w", encoding="utf-8") as target:
    target.write("\n".join(assets))
PY

while IFS= read -r asset; do
  code=$(console_qa_http GET "$asset" "$TOKEN" "" "$WORK/asset.body" "$WORK/asset.headers")
  console_qa_assert_code "$code" 200 "asset $asset" "$WORK/asset.body"
  if [[ "$asset" == *.js ]]; then
    grep -Eiq '^Content-Type:[[:space:]]*text/javascript' "$WORK/asset.headers"
  elif [[ "$asset" == *.css ]]; then
    grep -Eiq '^Content-Type:[[:space:]]*text/css' "$WORK/asset.headers"
  fi
done <"$WORK/assets"

code=$(console_qa_http GET /runtime "$TOKEN" "")
console_qa_assert_code "$code" 200 "binary SPA fallback"
console_qa_assert_contains 'id="root"' "$BODY" "binary SPA fallback root"

code=$(console_qa_http GET /api/v1/session "$TOKEN" "")
console_qa_assert_code "$code" 200 "binary read-only session"
console_qa_assert_json '.read_only == true and .actions_enabled == false and .collector_available == false' "binary session flags"

echo "binary smoke passed"
