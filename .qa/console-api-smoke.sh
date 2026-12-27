#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/.qa/console-smoke-lib.sh"
cd "$ROOT"

BIN="${BIN:?set BIN to the galaxy-console binary}"
TOKEN="${TOKEN:-ci-console-token}"
CFG_SOURCE="${CFG_SOURCE:-$ROOT/sensor/interface/deploy/collector.yaml.example}"
PORT="${PORT:-18080}"

console_qa_require_tools
console_qa_init_work

CFG="${CFG:-$WORK/collector.yaml}"
cp "$CFG_SOURCE" "$CFG"
chmod 0640 "$CFG"

cleanup_api() {
  local status=$?
  console_qa_copy_evidence api
  if [ "${CONSOLE_STOP_FORCED:-0}" = "1" ]; then
    printf 'forced-kill\n' >"$EVIDENCE/shutdown-forced"
  fi
  if [ -f "$CFG" ]; then
    cp "$CFG" "$EVIDENCE/config-final.yaml" 2>/dev/null || true
  fi
  if [ -f "$CFG.bak" ]; then
    cp "$CFG.bak" "$EVIDENCE/config-final.yaml.bak" 2>/dev/null || true
  fi
  console_qa_cleanup
  exit "$status"
}
trap cleanup_api EXIT

assert_header() {
  local name="$1"
  local pattern="$2"
  local description="$3"
  local file="${4:-$HEADERS}"
  if ! grep -Eiq "^${name}:[[:space:]]*${pattern}" "$file"; then
    echo "FAIL: $description (missing header $name)" >&2
    sed -n '1,120p' "$file" >&2 || true
    return 1
  fi
}

echo "== read-only API contract =="
console_qa_start "$BIN" "$CFG" --read-only --collector-bin "$WORK/missing-collector"

code=$(console_qa_http GET /healthz "" "")
console_qa_assert_code "$code" 200 "GET /healthz"
test "$(cat "$BODY")" = "ok"

code=$(console_qa_http GET /api/v1/health "" "")
console_qa_assert_code "$code" 200 "GET /api/v1/health"
console_qa_assert_json '.status == "ok" and (.version | type == "string" and length > 0) and (.time | type == "string" and length > 0)' "health payload"

code=$(console_qa_http GET /api/v1/session "" "")
console_qa_assert_code "$code" 401 "session without token"
console_qa_assert_json '.error.code == "unauthorized"' "unauthorized code"
assert_header "WWW-Authenticate" 'Bearer[[:space:]]+realm="galaxy-console"' "WWW-Authenticate"

code=$(console_qa_http GET /api/v1/session "wrong-token" "")
console_qa_assert_code "$code" 401 "session with wrong token"

code=$(console_qa_http GET /api/v1/session "$TOKEN" "")
console_qa_assert_code "$code" 200 "session with token"
console_qa_assert_json '.authenticated == true and .read_only == true and .actions_enabled == false and .collector_available == false and (.version | length > 0)' "read-only session"

code=$(console_qa_http GET / "" "")
console_qa_assert_code "$code" 200 "GET /"
console_qa_assert_contains 'id="root"' "$BODY" "embedded frontend index"
assert_header "Cache-Control" 'no-cache' "index cache-control"
assert_header "Content-Security-Policy" "default-src 'self'" "CSP present on index"
assert_header "X-Content-Type-Options" 'nosniff' "nosniff present on index"
assert_header "X-Frame-Options" 'DENY' "frame denial present on index"
assert_header "Referrer-Policy" 'no-referrer' "referrer policy present on index"
assert_header "Permissions-Policy" 'camera=\(\), microphone=\(\), geolocation=\(\)' "permissions policy present on index"
assert_header "Cross-Origin-Opener-Policy" 'same-origin' "opener policy present on index"

code=$(console_qa_http GET /runtime "" "")
console_qa_assert_code "$code" 200 "GET /runtime SPA fallback"
console_qa_assert_contains 'id="root"' "$BODY" "SPA fallback serves index"

code=$(console_qa_http GET /assets/missing.js "" "")
console_qa_assert_code "$code" 404 "missing static asset"

code=$(console_qa_http GET /api/v1/does-not-exist "$TOKEN" "")
console_qa_assert_code "$code" 404 "unknown API path"
console_qa_assert_json '.error.code == "not_found"' "unknown API error code"
if grep -Fq 'id="root"' "$BODY"; then
  echo "FAIL: unknown API path leaked the SPA index" >&2
  exit 1
fi

code=$(console_qa_http POST /runtime "" "")
console_qa_assert_code "$code" 405 "POST /runtime"
assert_header "Allow" 'GET' "POST /runtime Allow header"

code=$(console_qa_http POST /api/v1/does-not-exist "$TOKEN" "")
console_qa_assert_code "$code" 404 "unknown API path with POST"
console_qa_assert_json '.error.code == "not_found"' "unknown API POST error code"

code=$(console_qa_http PUT /api/v1/config "$TOKEN" "")
console_qa_assert_code "$code" 403 "read-only config save"
console_qa_assert_json '.error.code == "read_only"' "read-only config error"

code=$(console_qa_http POST /api/v1/jobs "$TOKEN" "")
console_qa_assert_code "$code" 403 "read-only job create"
console_qa_assert_json '.error.code == "read_only"' "read-only job error"

python3 - "$WORK/large.json" <<'PY'
import json
import sys

with open(sys.argv[1], "w", encoding="utf-8") as target:
    json.dump({"yaml": "x" * 1_100_000}, target)
PY
code=$(console_qa_http POST /api/v1/config/validate "$TOKEN" "$WORK/large.json")
console_qa_assert_code "$code" 413 "oversized config validate body"
console_qa_assert_json '.error.code == "request_too_large"' "oversized body error code"

code=$(console_qa_http GET /api/v1/config "$TOKEN" "")
console_qa_assert_code "$code" 200 "GET config"
console_qa_assert_json '.valid == true and (.yaml | length > 0) and .config.sensor.name == "edge-01"' "valid config view"

code=$(console_qa_http POST /api/v1/config/validate "$TOKEN" "$WORK/large.json")
console_qa_assert_code "$code" 413 "oversized validate again"

python3 - "$CFG_SOURCE" "$WORK/good.json" <<'PY'
import json
import sys

source_path = sys.argv[1]
path = sys.argv[2]
with open(source_path, encoding="utf-8") as source:
    yaml_text = source.read()
with open(path, "w", encoding="utf-8") as target:
    json.dump({"yaml": yaml_text}, target)
PY

code=$(console_qa_http POST /api/v1/config/render "$TOKEN" "$WORK/good.json")
console_qa_assert_code "$code" 200 "render config"
console_qa_assert_json '.valid == true and (.artifacts | length >= 4) and (.compose | contains("services:"))' "render artifacts"
console_qa_assert_json '[.artifacts[].path] | index("zeek/local.zeek") != null and index("suricata/run-suricata.sh") != null' "expected render artifact paths"

python3 - "$WORK/bad-unknown.json" <<'PY'
import json
import sys

with open(sys.argv[1], "w", encoding="utf-8") as target:
    json.dump({"yaml": "version: 1\nunknown_field: true\n"}, target)
PY
code=$(console_qa_http POST /api/v1/config/validate "$TOKEN" "$WORK/bad-unknown.json")
console_qa_assert_code "$code" 200 "validate unknown field"
console_qa_assert_json '.valid == false and (.details | length > 0)' "unknown field rejected"

python3 - "$WORK/bad-multi.json" <<'PY'
import json
import sys

with open(sys.argv[1], "w", encoding="utf-8") as target:
    json.dump({"yaml": "version: 1\n---\nversion: 1\n"}, target)
PY
code=$(console_qa_http POST /api/v1/config/validate "$TOKEN" "$WORK/bad-multi.json")
console_qa_assert_code "$code" 200 "validate multi-document YAML"
console_qa_assert_json '.valid == false and (.details | length > 0)' "multi-document YAML rejected"

echo "== writable config atomicity =="
console_qa_stop

ORIG="$WORK/orig.yaml"
cp "$CFG" "$ORIG"
chmod 0640 "$CFG"
OLD_HASH=$(console_qa_sha256 "$CFG")

console_qa_start "$BIN" "$CFG" --collector-bin "$WORK/missing-collector"

sed 's/name: edge-01/name: ci-save/' "$CFG" >"$WORK/new.yaml"
console_qa_yaml_json "$WORK/new.yaml" "$WORK/put.json"
code=$(console_qa_http PUT /api/v1/config "$TOKEN" "$WORK/put.json")
console_qa_assert_code "$code" 200 "save valid config"
console_qa_assert_json '.valid == true and .backup_available == true' "saved config view"
cmp "$CFG" "$WORK/new.yaml" || {
  echo "FAIL: saved config does not match request body" >&2
  exit 1
}
cmp "$CFG.bak" "$ORIG" || {
  echo "FAIL: config backup does not match the original file" >&2
  exit 1
}
test "$(console_qa_file_mode "$CFG")" = "640"
test "$(console_qa_file_mode "$CFG.bak")" = "640"
if find "$WORK" -maxdepth 1 -name '.collector.yaml.tmp-*' | grep -q .; then
  echo "FAIL: temporary config file was left behind" >&2
  exit 1
fi
test "$OLD_HASH" != "$(console_qa_sha256 "$CFG")"

hash_before=$(console_qa_sha256 "$CFG")
bak_before=$(console_qa_sha256 "$CFG.bak")

python3 - "$WORK/invalid-version.json" <<'PY'
import json
import sys

with open(sys.argv[1], "w", encoding="utf-8") as target:
    json.dump({"yaml": "version: 2\n"}, target)
PY
code=$(console_qa_http PUT /api/v1/config "$TOKEN" "$WORK/invalid-version.json")
console_qa_assert_code "$code" 422 "reject invalid config save"
console_qa_assert_json '.error.code == "invalid_config" and (.error.details | length > 0)' "invalid save details"
test "$(console_qa_sha256 "$CFG")" = "$hash_before"
test "$(console_qa_sha256 "$CFG.bak")" = "$bak_before"

python3 - "$WORK/invalid-unknown.json" <<'PY'
import json
import sys

with open(sys.argv[1], "w", encoding="utf-8") as target:
    json.dump({"yaml": "version: 1\nunknown_field: true\n"}, target)
PY
code=$(console_qa_http PUT /api/v1/config "$TOKEN" "$WORK/invalid-unknown.json")
console_qa_assert_code "$code" 422 "reject unknown field save"
test "$(console_qa_sha256 "$CFG")" = "$hash_before"
test "$(console_qa_sha256 "$CFG.bak")" = "$bak_before"

python3 - "$WORK/invalid-multi.json" <<'PY'
import json
import sys

with open(sys.argv[1], "w", encoding="utf-8") as target:
    json.dump({"yaml": "version: 1\n---\nversion: 1\n"}, target)
PY
code=$(console_qa_http PUT /api/v1/config "$TOKEN" "$WORK/invalid-multi.json")
console_qa_assert_code "$code" 422 "reject multi-document save"
test "$(console_qa_sha256 "$CFG")" = "$hash_before"
test "$(console_qa_sha256 "$CFG.bak")" = "$bak_before"

save_pids=()
for index in $(seq 1 8); do
  sed "s/name: edge-01/name: ci-$index/" "$ORIG" >"$WORK/conc-$index.yaml"
  console_qa_yaml_json "$WORK/conc-$index.yaml" "$WORK/conc-$index.json"
  (
    code=$(console_qa_http PUT /api/v1/config "$TOKEN" "$WORK/conc-$index.json" "$WORK/conc-$index.body" "$WORK/conc-$index.headers")
    printf '%s\n' "$code" >"$WORK/conc-$index.code"
  ) &
  save_pids+=("$!")
done
for pid in "${save_pids[@]}"; do
  wait "$pid" || true
done

for index in $(seq 1 8); do
  code=$(cat "$WORK/conc-$index.code")
  console_qa_assert_code "$code" 200 "concurrent save $index" "$WORK/conc-$index.body"
done
code=$(console_qa_http GET /api/v1/config "$TOKEN" "")
console_qa_assert_code "$code" 200 "GET config after concurrent saves"
console_qa_assert_json '.valid == true' "concurrent final config is valid"
grep -Eq 'name: ci-[1-8]' "$CFG"
grep -Eq '^version: 1$' "$CFG.bak"
grep -Eq '^sensor:$' "$CFG.bak"
if find "$WORK" -maxdepth 1 -name '.collector.yaml.tmp-*' | grep -q .; then
  echo "FAIL: temporary config file was left behind after concurrent saves" >&2
  exit 1
fi

echo "== first save permissions =="
console_qa_stop
CFG="$WORK/first.yaml"
rm -f "$CFG" "$CFG.bak"
console_qa_start "$BIN" "$CFG" --collector-bin "$WORK/missing-collector"
code=$(console_qa_http PUT /api/v1/config "$TOKEN" "$WORK/put.json")
console_qa_assert_code "$code" 200 "first config save"
test "$(console_qa_file_mode "$CFG")" = "600"
test ! -e "$CFG.bak"

echo "== dependency failures are in-band =="
console_qa_stop
mkdir -p "$WORK/empty-bin"
CONSOLE_CHILD_PATH="$WORK/empty-bin" console_qa_start "$BIN" "$CFG" --collector-bin "$WORK/missing-collector"

code=$(console_qa_http GET /api/v1/session "$TOKEN" "")
console_qa_assert_code "$code" 200 "session on dependency-degraded instance"
console_qa_assert_json '.read_only == false and .actions_enabled == false and .collector_available == false' "degraded session flags"

code=$(console_qa_http GET /api/v1/status "$TOKEN" "")
console_qa_assert_code "$code" 200 "status is in-band"
console_qa_assert_json '.error == "" and .report != null and .report.healthy == false and (.report.errors | length > 0)' "degraded status report"

code=$(console_qa_http GET /api/v1/containers "$TOKEN" "")
console_qa_assert_code "$code" 200 "containers is in-band"
console_qa_assert_json '.containers == null and (.error | length > 0)' "degraded containers error"

code=$(console_qa_http GET '/api/v1/logs?service=zeek&tail=10' "$TOKEN" "")
console_qa_assert_code "$code" 200 "logs is in-band"
console_qa_assert_json '.service == "zeek" and .tail == 10 and (.error | length > 0)' "degraded logs error"

code=$(console_qa_http GET /api/v1/overview "$TOKEN" "")
console_qa_assert_code "$code" 200 "overview is in-band"
console_qa_assert_json '.config_valid == true and .status != null and (.status.healthy == false) and (.containers_error | length > 0)' "degraded overview partial data"

for query in 'service=bad' 'service=zeek&tail=0' 'service=zeek&tail=10001' 'service=zeek&tail=abc' ''; do
  code=$(console_qa_http GET "/api/v1/logs?$query" "$TOKEN" "")
  console_qa_assert_code "$code" 400 "invalid logs query: $query"
  console_qa_assert_json '.error.code == "invalid_parameter"' "invalid logs error: $query"
done

echo "== invalid configuration error paths =="
console_qa_stop
MISSING_CFG="$WORK/missing-config.yaml"
rm -f "$MISSING_CFG"
console_qa_start "$BIN" "$MISSING_CFG" --read-only --collector-bin "$WORK/missing-collector"

code=$(console_qa_http GET /api/v1/status "$TOKEN" "")
console_qa_assert_code "$code" 200 "status with missing config"
console_qa_assert_json '.report == null and (.error | length > 0)' "missing config status error"

code=$(console_qa_http GET /api/v1/containers "$TOKEN" "")
console_qa_assert_code "$code" 200 "containers with missing config"
console_qa_assert_json '.containers == null and (.error | length > 0)' "missing config containers error"

code=$(console_qa_http GET '/api/v1/logs?service=zeek&tail=10' "$TOKEN" "")
console_qa_assert_code "$code" 200 "logs with missing config"
console_qa_assert_json '.error | length > 0' "missing config logs error"

code=$(console_qa_http GET /api/v1/overview "$TOKEN" "")
console_qa_assert_code "$code" 200 "overview with missing config"
console_qa_assert_json '.config_valid == false and .status == null and (.status_error | length > 0) and (.containers_error | length > 0)' "missing config overview"

echo "API smoke passed"
