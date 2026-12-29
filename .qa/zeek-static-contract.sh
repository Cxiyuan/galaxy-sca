#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Print the value of key=... inside the named [section] of a zeekctl node.cfg.
# Only the exact section is considered, so a type=proxy in another node cannot
# satisfy the proxy-1 contract.
node_section_value() {
  local file="$1"
  local section="$2"
  local key="$3"
  awk -v want="[$section]" -v want_key="$key" '
    $0 == want { in_section = 1; next }
    /^\[/ { in_section = 0 }
    in_section {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      eq = index(line, "=")
      if (eq > 0) {
        key_part = substr(line, 1, eq - 1)
        sub(/[[:space:]]+$/, "", key_part)
        if (key_part == want_key) {
          value = substr(line, eq + 1)
          sub(/^[[:space:]]+/, "", value)
          sub(/[[:space:]]+$/, "", value)
          print value
          exit
        }
      }
    }
  ' "$file"
}

node_section_count() {
  grep -Ec '^\[[^]]+\]$' "$1" || true
}

expect_node_role() {
  local file="$1"
  local section="$2"
  local role="$3"
  local got
  got="$(node_section_value "$file" "$section" type)"
  if [ "$got" != "$role" ]; then
    fail "$file [$section] type=${got:-<missing>}, want $role"
  fi
}

# A zeekctl cluster with manager/logger/proxy-1/worker-1 defines four nodes;
# worker-1 with lb_procs=2 expands to two worker processes, hence the
# five-node / two-worker runtime topology asserted by ci/smoke.sh.
check_node_topology() {
  local file="$1"
  local sections
  sections="$(node_section_count "$file")"
  if [ "$sections" -ne 4 ]; then
    fail "$file must define exactly 4 zeekctl nodes (manager/logger/proxy-1/worker-1), got $sections"
  fi
  expect_node_role "$file" manager manager
  expect_node_role "$file" logger logger
  expect_node_role "$file" proxy-1 proxy
  expect_node_role "$file" worker-1 worker
}

# Read stop_grace_period from one Compose service block. Matching the whole
# file would allow another service (e.g. suricata) to mask a missing Zeek
# setting; both services currently use 30s.
expect_compose_stop_grace() {
  local file="$1"
  local service="$2"
  local want="$3"
  local detail
  if ! detail="$(awk -v want_service="$service" -v want_grace="$want" '
    /^  [A-Za-z0-9_.-]+:[[:space:]]*$/ {
      current = $0
      sub(/^  /, "", current)
      sub(/:.*/, "", current)
      in_service = (current == want_service)
      next
    }
    in_service {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      if (index(line, "stop_grace_period:") == 1) {
        value = substr(line, length("stop_grace_period:") + 1)
        gsub(/[[:space:]"]/, "", value)
        found = 1
        matches = (value == want_grace)
      }
    }
    END {
      if (!found) { print "missing"; exit 1 }
      if (!matches) { print "mismatch"; exit 1 }
      print "ok"
    }
  ' "$file")"; then
    fail "$file service $service stop_grace_period must be \"${want}\" (${detail:-awk failed})"
  fi
}

# Extract the body of `event zeek_init() &priority=5 { ... }` with brace
# counting. This ties the CaptureLoss filter to the priority-5 handler instead
# of accepting the three strings anywhere in the file.
capture_loss_event_block() {
  awk '
    function brace_delta(s, i, c, n) {
      n = 0
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "{") n++
        else if (c == "}") n--
      }
      return n
    }
    BEGIN { in_event = 0; started = 0; depth = 0 }
    !in_event && /^[[:space:]]*event[[:space:]]+zeek_init[[:space:]]*\([[:space:]]*\)[[:space:]]*&priority[[:space:]]*=[[:space:]]*5/ {
      in_event = 1
    }
    in_event {
      print
      depth += brace_delta($0)
      if (depth > 0) started = 1
      if (started && depth <= 0) exit
    }
  ' "$1"
}

echo "== rendered Zeek cluster contract =="
for dir in sensor/internal/render/testdata/golden/*/; do
  node_cfg="$dir/zeek/node.cfg"
  zeekctl_cfg="$dir/zeek/zeekctl.cfg"
  local_zeek="$dir/zeek/local.zeek"
  test -f "$node_cfg" || fail "missing $node_cfg"
  test -f "$zeekctl_cfg" || fail "missing $zeekctl_cfg"
  test -f "$local_zeek" || fail "missing $local_zeek"

  check_node_topology "$node_cfg"
  grep -Eq '^StopTimeout[[:space:]]*=[[:space:]]*20$' "$zeekctl_cfg" \
    || fail "$zeekctl_cfg StopTimeout must be 20 (< Compose 30s)"
  grep -q '^@load misc/capture-loss$' "$local_zeek" \
    || fail "$local_zeek does not load misc/capture-loss"
done

echo "== CI Zeek config =="
ci_node_cfg=sensor/docker/zeek/ci/node.cfg
check_node_topology "$ci_node_cfg"
ci_lb_procs="$(node_section_value "$ci_node_cfg" worker-1 lb_procs)"
if [ "$ci_lb_procs" != "2" ]; then
  fail "$ci_node_cfg [worker-1] lb_procs must be 2 (5 nodes / 2 workers), got ${ci_lb_procs:-<missing>}"
fi
grep -Eq '^StopTimeout[[:space:]]*=[[:space:]]*20$' sensor/docker/zeek/ci/zeekctl.cfg \
  || fail "CI zeekctl.cfg StopTimeout must be 20"
grep -q '^@load sensor$' sensor/docker/zeek/ci/local.zeek \
  || fail "CI local.zeek must @load sensor so the smoke exercises sensor.zeek's capture-loss TSV override"

echo "== capture-loss TSV filter ordering =="
sensor_zeek=sensor/docker/zeek/scripts/sensor.zeek
grep -q '^@load misc/capture-loss$' "$sensor_zeek" \
  || fail "sensor.zeek does not load misc/capture-loss"
grep -q '^@load policy/tuning/json-logs$' "$sensor_zeek" \
  || fail "sensor.zeek must load policy/tuning/json-logs; otherwise the capture-loss TSV override is not exercised"
add_filter_count="$(grep -Fc 'Log::add_filter(CaptureLoss::LOG,' "$sensor_zeek" || true)"
if [ "$add_filter_count" -ne 1 ]; then
  fail "sensor.zeek must contain exactly one Log::add_filter(CaptureLoss::LOG), got $add_filter_count"
fi
load_line="$(grep -n '^@load misc/capture-loss$' "$sensor_zeek" | head -n 1 | cut -d: -f1 || true)"
event_line="$(grep -nE '^[[:space:]]*event[[:space:]]+zeek_init[[:space:]]*\([[:space:]]*\)[[:space:]]*&priority[[:space:]]*=[[:space:]]*5' "$sensor_zeek" | head -n 1 | cut -d: -f1 || true)"
if [ -z "$load_line" ] || [ -z "$event_line" ] || [ "$load_line" -ge "$event_line" ]; then
  fail "sensor.zeek must load misc/capture-loss before its priority=5 zeek_init (load=${load_line:-missing}, event=${event_line:-missing})"
fi
capture_block="$(capture_loss_event_block "$sensor_zeek")"
if [ -z "$capture_block" ]; then
  fail "sensor.zeek has no non-empty event zeek_init() &priority=5 body"
fi
capture_norm="$(printf '%s' "$capture_block" | tr -d '[:space:]')"
printf '%s' "$capture_norm" | grep -Fq 'Log::add_filter(CaptureLoss::LOG' \
  || fail "capture-loss add_filter must be inside the priority=5 zeek_init body"
printf '%s' "$capture_norm" | grep -Fq '$name="default"' \
  || fail "capture-loss filter must replace the default filter (name default)"
printf '%s' "$capture_norm" | grep -Fq '$path="capture_loss"' \
  || fail "capture-loss filter must target path capture_loss"
printf '%s' "$capture_norm" | grep -Fq 'use_json"]="F"' \
  || fail "capture-loss filter must force TSV output (use_json = F)"

echo "== galaxy L1 load order =="
galaxy_http=sensor/docker/zeek/scripts/galaxy-http.zeek
galaxy_1xx=sensor/docker/zeek/scripts/galaxy-http-1xx.zeek
test -f "$galaxy_1xx" || fail "missing $galaxy_1xx"
grep -q '^@load ./galaxy-http-1xx$' "$sensor_zeek" \
  || fail "sensor.zeek does not load galaxy-http-1xx after header-names"
galaxy_line="$(grep -n '^@load ./galaxy-http$' "$sensor_zeek" | head -n 1 | cut -d: -f1 || true)"
header_line="$(grep -n '^@load policy/protocols/http/header-names$' "$sensor_zeek" | head -n 1 | cut -d: -f1 || true)"
onexx_line="$(grep -n '^@load ./galaxy-http-1xx$' "$sensor_zeek" | head -n 1 | cut -d: -f1 || true)"
if [ -z "$galaxy_line" ] || [ -z "$header_line" ] || [ -z "$onexx_line" ] \
   || [ "$galaxy_line" -ge "$header_line" ] || [ "$header_line" -ge "$onexx_line" ]; then
  fail "sensor.zeek load order must be galaxy-http < header-names < galaxy-http-1xx (got ${galaxy_line:-missing}/${header_line:-missing}/${onexx_line:-missing})"
fi
if grep -n '\$server_header_names' "$galaxy_http" \
   | grep -v '^[0-9]*:[[:space:]]*#' >/dev/null; then
  fail "galaxy-http.zeek must not access \$server_header_names before header-names declares it"
fi

echo "== community-id is opt-in =="
if grep -Eq '^[[:space:]]*@load[[:space:]]+policy/protocols/conn/community-id-logging([[:space:]]|$)' "$sensor_zeek"; then
  fail "sensor.zeek must not load community-id unconditionally"
fi
default_local=sensor/internal/render/testdata/golden/default/zeek/local.zeek
off_local=sensor/internal/render/testdata/golden/community-id-off/zeek/local.zeek
grep -q '^@load policy/protocols/conn/community-id-logging$' "$default_local" \
  || fail "community-id-enabled golden local.zeek is missing the load"
grep -q '^redef CommunityID::seed = 0;$' "$default_local" \
  || fail "community-id-enabled golden local.zeek is missing seed 0"
if grep -q 'community-id-logging' "$off_local"; then
  fail "community-id-off golden local.zeek still loads community-id"
fi
if grep -Eq '^[[:space:]]*redef[[:space:]]+CommunityID::' "$off_local"; then
  fail "community-id-off golden local.zeek still redefs CommunityID"
fi

echo "== deploy stop window =="
expect_compose_stop_grace sensor/interface/deploy/docker-compose.yaml zeek 30s

echo "zeek static contract passed"
