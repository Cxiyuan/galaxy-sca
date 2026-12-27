#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/.qa/console-smoke-lib.sh"
cd "$ROOT"

BIN="${BIN:?set BIN to the galaxy-console binary}"
CFG_SOURCE="${CFG_SOURCE:-$ROOT/sensor/interface/deploy/collector.yaml.example}"
TOKEN="${TOKEN:-ci-console-token}"
PORT="${PORT:-18084}"

console_qa_require_tools
console_qa_init_work

CFG="$WORK/collector.yaml"
cp "$CFG_SOURCE" "$CFG"
chmod 0640 "$CFG"

cleanup_shutdown() {
  local status=$?
  console_qa_copy_evidence shutdown
  if [ "${CONSOLE_STOP_FORCED:-0}" = "1" ]; then
    printf 'forced-kill\n' >"$EVIDENCE/shutdown-forced"
  fi
  console_qa_cleanup
  exit "$status"
}
trap cleanup_shutdown EXIT

echo "== graceful SIGTERM shutdown =="
console_qa_start "$BIN" "$CFG" --read-only --collector-bin "$WORK/missing-collector"

code=$(console_qa_http GET /healthz "" "")
console_qa_assert_code "$code" 200 "shutdown healthz"

code=$(console_qa_http GET / "$TOKEN" "")
console_qa_assert_code "$code" 200 "shutdown index"
console_qa_assert_contains 'id="root"' "$BODY" "shutdown index root"

console_qa_stop

if [ "${CONSOLE_STOP_FORCED:-0}" = "1" ]; then
  echo "FAIL: console required SIGKILL after SIGTERM" >&2
  exit 1
fi
if [ "$CONSOLE_EXIT_CODE" != "0" ]; then
  echo "FAIL: console exited with $CONSOLE_EXIT_CODE after SIGTERM, want 0" >&2
  exit 1
fi
console_qa_assert_contains 'msg="shutting down"' "$LOG" "graceful shutdown log"

echo "shutdown smoke passed"
