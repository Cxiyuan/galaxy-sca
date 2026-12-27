#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT/.qa/console-smoke-lib.sh"

DIST="${DIST:-$ROOT/sensor/console/web/dist}"
PORT="${PORT:-4173}"
MOCK_LOG="${MOCK_LOG:-$(mktemp)}"
MOCK_PID=""

cleanup() {
  local status=$?
  if [ -n "$MOCK_PID" ] && console_qa_process_alive "$MOCK_PID"; then
    kill "$MOCK_PID" 2>/dev/null || true
    wait "$MOCK_PID" 2>/dev/null || true
  fi
  exit "$status"
}
trap cleanup EXIT

if ! DIST="$(console_qa_resolve_dist "$DIST")"; then
  echo "missing built frontend index.html under $DIST" >&2
  exit 1
fi

if [ ! -f "$DIST/index.html" ]; then
  echo "missing built frontend at $DIST/index.html" >&2
  exit 1
fi

python3 "$ROOT/sensor/console/web/preview/mock_server.py" \
  --listen "127.0.0.1:$PORT" \
  --dist "$DIST" >"$MOCK_LOG" 2>&1 &
MOCK_PID=$!

for _ in $(seq 1 100); do
  if curl -fsS --max-time 1 "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
    break
  fi
  if ! console_qa_process_alive "$MOCK_PID"; then
    echo "mock server exited before becoming ready" >&2
    sed -n '1,200p' "$MOCK_LOG" >&2 || true
    exit 1
  fi
  sleep 0.1
done

if ! curl -fsS --max-time 1 "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
  echo "mock server did not become ready" >&2
  sed -n '1,200p' "$MOCK_LOG" >&2 || true
  exit 1
fi

cd "$ROOT/.qa/console-e2e"
if [ ! -d node_modules/@playwright/test ]; then
  echo "missing .qa/console-e2e/node_modules; run npm ci there first" >&2
  exit 1
fi

E2E_TOKEN="${E2E_TOKEN:-demo}" \
E2E_BASE_URL="http://127.0.0.1:$PORT" \
  npm run test:e2e
