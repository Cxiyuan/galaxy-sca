#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/.qa/console-smoke-lib.sh"
cd "$ROOT"

BIN="${BIN:?set BIN to the galaxy-console binary}"
FAKE_COLLECTOR="${FAKE_COLLECTOR:-$ROOT/.qa/fake-collector.sh}"
CFG_SOURCE="${CFG_SOURCE:-$ROOT/sensor/interface/deploy/collector.yaml.example}"
TOKEN="${TOKEN:-ci-console-token}"
PORT="${PORT:-18081}"

console_qa_require_tools
console_qa_init_work

chmod +x "$FAKE_COLLECTOR"
CFG="$WORK/collector.yaml"
cp "$CFG_SOURCE" "$CFG"
chmod 0640 "$CFG"

cleanup_jobs() {
  local status=$?
  console_qa_copy_evidence jobs
  for detail in render-detail rules-detail; do
    if [ -f "$WORK/$detail.json" ]; then
      cp "$WORK/$detail.json" "$EVIDENCE/$detail.json" 2>/dev/null || true
    fi
  done
  if [ -f "$WORK/fake-calls.log" ]; then
    cp "$WORK/fake-calls.log" "$EVIDENCE/fake-calls.log" 2>/dev/null || true
  fi
  console_qa_cleanup
  exit "$status"
}
trap cleanup_jobs EXIT

printf '%s\n' '{"action":"explode"}' >"$WORK/unknown.json"
printf '%s\n' '{"action":"restart"}' >"$WORK/restart.json"
printf '%s\n' '{"action":"check"}' >"$WORK/check.json"
printf '%s\n' '{"action":"render"}' >"$WORK/render.json"
printf '%s\n' '{"action":"rules"}' >"$WORK/rules.json"

echo "== jobs against fake collector =="
export FAKE_CALLS="$WORK/fake-calls.log"
console_qa_start "$BIN" "$CFG" --collector-bin "$FAKE_COLLECTOR"

code=$(console_qa_http POST /api/v1/jobs "$TOKEN" "$WORK/unknown.json")
console_qa_assert_code "$code" 400 "unknown action"
console_qa_assert_json '.error.code == "invalid_action"' "unknown action error code"

code=$(console_qa_http GET /api/v1/jobs/missing "$TOKEN" "")
console_qa_assert_code "$code" 404 "missing job"
console_qa_assert_json '.error.code == "job_not_found"' "missing job error code"

code=$(console_qa_http POST /api/v1/jobs "$TOKEN" "$WORK/restart.json")
console_qa_assert_code "$code" 202 "start restart"
console_qa_assert_json '.job.status == "running" and .job.exit_code == null and .job.finished_at == null' "running summary"
restart_id=$(jq -r '.job.id' "$BODY")
test -n "$restart_id"

code=$(console_qa_http POST /api/v1/jobs "$TOKEN" "$WORK/check.json")
console_qa_assert_code "$code" 409 "second job while running"
console_qa_assert_json '.error.code == "conflict"' "concurrent job error code"

code=$(console_qa_http GET /api/v1/jobs "$TOKEN" "")
console_qa_assert_code "$code" 200 "list while running"
console_qa_assert_json ".running != null and .running.id == \"$restart_id\"" "running job listed"

code=$(console_qa_http POST "/api/v1/jobs/$restart_id/cancel" "$TOKEN" "")
console_qa_assert_code "$code" 200 "cancel running job"
console_qa_assert_json '.job.status == "canceled" and .job.finished_at != null' "canceled summary"

code=$(console_qa_http GET "/api/v1/jobs/$restart_id" "$TOKEN" "")
console_qa_assert_code "$code" 200 "get canceled job"
console_qa_assert_json '.job.status == "canceled" and .job.finished_at != null' "canceled detail"

code=$(console_qa_http POST "/api/v1/jobs/$restart_id/cancel" "$TOKEN" "")
console_qa_assert_code "$code" 409 "cancel finished job"
console_qa_assert_json '.error.code == "conflict"' "finished cancel error code"

code=$(console_qa_http POST /api/v1/jobs/missing/cancel "$TOKEN" "")
console_qa_assert_code "$code" 404 "cancel missing job"
console_qa_assert_json '.error.code == "job_not_found"' "cancel missing error code"

code=$(console_qa_http POST /api/v1/jobs "$TOKEN" "$WORK/render.json")
console_qa_assert_code "$code" 202 "start render"
render_id=$(jq -r '.job.id' "$BODY")
test -n "$render_id"
console_qa_wait_job "$render_id" "$WORK/render-detail.json" "$WORK/render-detail.headers"
console_qa_assert_json '.job.status == "failed" and .job.exit_code == 7 and (.job.error | length > 0)' "render failure" "$WORK/render-detail.json"
console_qa_assert_json '.job.output | contains("render stdout") and contains("render stderr")' "render merged output" "$WORK/render-detail.json"

code=$(console_qa_http POST /api/v1/jobs "$TOKEN" "$WORK/rules.json")
console_qa_assert_code "$code" 202 "start rules"
rules_id=$(jq -r '.job.id' "$BODY")
test -n "$rules_id"
console_qa_wait_job "$rules_id" "$WORK/rules-detail.json" "$WORK/rules-detail.headers"
console_qa_assert_json '.job.status == "succeeded"' "rules status" "$WORK/rules-detail.json"
console_qa_assert_json '(.job.output | utf8bytelength) <= 1048576' "rules output cap" "$WORK/rules-detail.json"
console_qa_assert_json '.job.output | contains("[output truncated]")' "rules truncation marker" "$WORK/rules-detail.json"

code=$(console_qa_http GET /api/v1/jobs "$TOKEN" "")
console_qa_assert_code "$code" 200 "list after jobs"
console_qa_assert_json '.running == null and (.jobs | length) >= 3 and .jobs[0].action == "rules"' "newest-first jobs list"

echo "== jobs with missing collector =="
console_qa_stop
console_qa_start "$BIN" "$CFG" --collector-bin "$WORK/missing-collector"

code=$(console_qa_http GET /api/v1/session "$TOKEN" "")
console_qa_assert_code "$code" 200 "session with missing collector"
console_qa_assert_json '.actions_enabled == false and .collector_available == false' "missing collector session flags"

code=$(console_qa_http POST /api/v1/jobs "$TOKEN" "$WORK/check.json")
console_qa_assert_code "$code" 503 "missing collector actions"
console_qa_assert_json '.error.code == "actions_unavailable"' "missing collector error code"

echo "jobs smoke passed"
