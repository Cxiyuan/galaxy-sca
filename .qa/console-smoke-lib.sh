#!/usr/bin/env bash
# Shared helpers for galaxy-console black-box QA scripts.
#
# This file is intentionally sourced, not executed. Callers must enable
# `set -euo pipefail` before sourcing it.

console_qa_root() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

console_qa_require_tools() {
  local tool
  for tool in curl jq python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "missing required tool: $tool" >&2
      return 1
    fi
  done
}

console_qa_init_work() {
  WORK="${WORK:-$(mktemp -d)}"
  EVIDENCE="${EVIDENCE:-$WORK/evidence}"
  mkdir -p "$WORK" "$EVIDENCE"

  LOG="${LOG:-$WORK/console.log}"
  BODY="${BODY:-$WORK/body.out}"
  HEADERS="${HEADERS:-$WORK/headers.out}"
  CONSOLE_PID=""
}

console_qa_cleanup() {
  console_qa_stop || true
}

console_qa_process_alive() {
  local pid="$1"
  local state

  kill -0 "$pid" 2>/dev/null || return 1
  if command -v ps >/dev/null 2>&1; then
    state="$(ps -o stat= -p "$pid" 2>/dev/null | tr -d '[:space:]' || true)"
    case "$state" in
      ""|Z*) return 1 ;;
    esac
  fi

  return 0
}

console_qa_stop() {
  local pid="${CONSOLE_PID:-}"
  local attempt
  local grace="${CONSOLE_STOP_GRACE:-15}"

  CONSOLE_STOP_FORCED="${CONSOLE_STOP_FORCED:-0}"
  CONSOLE_EXIT_CODE=""
  if [ -n "$pid" ] && console_qa_process_alive "$pid"; then
    echo "stopping console pid=$pid with SIGTERM" >&2
    kill "$pid" 2>/dev/null || true
    for attempt in $(seq 1 $((grace * 10))); do
      if ! console_qa_process_alive "$pid"; then
        break
      fi
      sleep 0.1
    done
    if console_qa_process_alive "$pid"; then
      CONSOLE_STOP_FORCED=1
      echo "WARN: console $pid did not exit within ${grace}s after SIGTERM; sending SIGKILL" >&2
      kill -KILL "$pid" 2>/dev/null || true
    else
      echo "console pid=$pid exited after SIGTERM" >&2
    fi
  fi
  if [ -n "$pid" ]; then
    if wait "$pid" 2>/dev/null; then
      CONSOLE_EXIT_CODE=0
    else
      CONSOLE_EXIT_CODE=$?
    fi
  fi
  CONSOLE_PID=""
}

console_qa_start() {
  local bin="$1"
  local config="$2"
  shift 2

  if [ ! -x "$bin" ]; then
    echo "console binary is not executable: $bin" >&2
    return 1
  fi

  : >"$LOG"
  if [ -n "${CONSOLE_CHILD_PATH:-}" ]; then
    env PATH="$CONSOLE_CHILD_PATH" "$bin" \
      --listen "127.0.0.1:$PORT" \
      --config "$config" \
      --token "$TOKEN" \
      "$@" >>"$LOG" 2>&1 &
  else
    "$bin" \
      --listen "127.0.0.1:$PORT" \
      --config "$config" \
      --token "$TOKEN" \
      "$@" >>"$LOG" 2>&1 &
  fi
  CONSOLE_PID=$!

  local attempt
  for attempt in $(seq 1 200); do
    if curl -fsS --max-time 1 "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
      return 0
    fi
    if ! console_qa_process_alive "$CONSOLE_PID"; then
      echo "console exited before becoming ready" >&2
      sed -n '1,200p' "$LOG" >&2
      return 1
    fi
    sleep 0.1
  done

  echo "console did not become ready on 127.0.0.1:$PORT" >&2
  sed -n '1,200p' "$LOG" >&2
  return 1
}

# console_qa_http METHOD PATH TOKEN [BODY_FILE [OUT_BODY [OUT_HEADERS]]]
# Prints the HTTP status code. TOKEN may be empty for public endpoints.
console_qa_http() {
  local method="$1"
  local path="$2"
  local token="${3:-}"
  local body_file="${4:-}"
  local out_body="${5:-$BODY}"
  local out_headers="${6:-$HEADERS}"
  local -a args=(
    --silent
    --show-error
    --max-time 45
    --request "$method"
    --output "$out_body"
    --dump-header "$out_headers"
    --write-out "%{http_code}"
  )

  if [ -n "$token" ]; then
    args+=(--header "Authorization: Bearer $token")
  fi
  if [ -n "$body_file" ]; then
    args+=(--header "Content-Type: application/json" --data-binary "@$body_file")
  fi

  args+=("http://127.0.0.1:$PORT$path")
  curl "${args[@]}"
}

console_qa_assert_code() {
  local got="$1"
  local want="$2"
  local description="$3"
  local body_file="${4:-$BODY}"

  if [ "$got" != "$want" ]; then
    echo "FAIL: $description (got HTTP $got, want $want)" >&2
    sed -n '1,120p' "$body_file" >&2 || true
    return 1
  fi
}

console_qa_assert_json() {
  local expression="$1"
  local description="$2"
  local file="${3:-$BODY}"

  if ! jq -e "$expression" "$file" >/dev/null; then
    echo "FAIL: $description" >&2
    echo "jq expression: $expression" >&2
    sed -n '1,160p' "$file" >&2 || true
    return 1
  fi
}

console_qa_assert_contains() {
  local needle="$1"
  local file="$2"
  local description="$3"

  if ! grep -Fq -- "$needle" "$file"; then
    echo "FAIL: $description (missing: $needle)" >&2
    sed -n '1,120p' "$file" >&2 || true
    return 1
  fi
}

console_qa_file_mode() {
  local path="$1"
  if stat -c '%a' "$path" >/dev/null 2>&1; then
    stat -c '%a' "$path"
  else
    stat -f '%Lp' "$path"
  fi
}

console_qa_sha256() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print $1}'
  else
    shasum -a 256 "$path" | awk '{print $1}'
  fi
}

console_qa_yaml_json() {
  local yaml_file="$1"
  local json_file="$2"

  python3 - "$yaml_file" "$json_file" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    yaml_text = source.read()
with open(sys.argv[2], "w", encoding="utf-8") as target:
    json.dump({"yaml": yaml_text}, target)
PY
}

console_qa_wait_job() {
  local job_id="$1"
  local body_file="$2"
  local headers_file="$3"
  local code job_status attempt
  local deadline=$(( $(date +%s) + ${JOB_WAIT_SECONDS:-120} ))

  for attempt in $(seq 1 600); do
    code=$(console_qa_http GET "/api/v1/jobs/$job_id" "$TOKEN" "" "$body_file" "$headers_file")
    console_qa_assert_code "$code" 200 "get job $job_id" "$body_file"
    if ! job_status=$(python3 "${ROOT:-$PWD}/.qa/job-status.py" "$body_file"); then
      echo "FAIL: job $job_id returned an unparseable detail response" >&2
      sed -n '1,160p' "$body_file" >&2 || true
      return 1
    fi
    if [ -n "${EVIDENCE:-}" ]; then
      printf '%s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$job_id" "$job_status" \
        >>"$EVIDENCE/job-polls.log"
    fi
    if [ "$job_status" != "running" ]; then
      return 0
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      break
    fi
    sleep 0.2
  done

  echo "FAIL: job $job_id did not finish within ${JOB_WAIT_SECONDS:-120}s" >&2
  sed -n '1,160p' "$body_file" >&2 || true
  return 1
}

console_qa_resolve_dist() {
  local dist="$1"
  local index

  if [ -f "$dist/index.html" ]; then
    printf '%s\n' "$dist"
    return 0
  fi

  index="$(find "$dist" -type f -name index.html -print -quit 2>/dev/null || true)"
  if [ -n "$index" ]; then
    dirname "$index"
    return 0
  fi

  return 1
}

console_qa_copy_evidence() {
  local prefix="$1"
  if [ -f "$LOG" ]; then
    cp "$LOG" "$EVIDENCE/${prefix}-console.log"
  fi
  if [ -f "$BODY" ]; then
    cp "$BODY" "$EVIDENCE/${prefix}-last-body.out"
  fi
  if [ -f "$HEADERS" ]; then
    cp "$HEADERS" "$EVIDENCE/${prefix}-last-headers.out"
  fi
}
