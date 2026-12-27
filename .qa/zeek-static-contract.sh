#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "== rendered Zeek cluster contract =="
for dir in sensor/internal/render/testdata/golden/*/; do
  node_cfg="$dir/zeek/node.cfg"
  zeekctl_cfg="$dir/zeek/zeekctl.cfg"
  local_zeek="$dir/zeek/local.zeek"
  test -f "$node_cfg" || fail "missing $node_cfg"
  test -f "$zeekctl_cfg" || fail "missing $zeekctl_cfg"
  test -f "$local_zeek" || fail "missing $local_zeek"

  grep -q '^\[proxy-1\]$' "$node_cfg" \
    || fail "$node_cfg has no proxy-1 node"
  grep -q '^type=proxy$' "$node_cfg" \
    || fail "$node_cfg proxy-1 is not type=proxy"
  grep -Eq '^StopTimeout[[:space:]]*=[[:space:]]*20$' "$zeekctl_cfg" \
    || fail "$zeekctl_cfg StopTimeout must be 20 (< Compose 30s)"
  grep -q '^@load misc/capture-loss$' "$local_zeek" \
    || fail "$local_zeek does not load misc/capture-loss"
done

echo "== CI Zeek config =="
grep -q '^\[proxy-1\]$' sensor/docker/zeek/ci/node.cfg \
  || fail "CI node.cfg has no proxy-1"
grep -Eq '^StopTimeout=20$' sensor/docker/zeek/ci/zeekctl.cfg \
  || fail "CI zeekctl.cfg StopTimeout must be 20"

echo "== capture-loss TSV filter ordering =="
grep -q '^@load misc/capture-loss$' sensor/docker/zeek/scripts/sensor.zeek \
  || fail "sensor.zeek does not load misc/capture-loss"
grep -Fq 'event zeek_init() &priority=5' sensor/docker/zeek/scripts/sensor.zeek \
  || fail "sensor.zeek capture-loss filter must use priority=5"
grep -Fq 'Log::add_filter(CaptureLoss::LOG' sensor/docker/zeek/scripts/sensor.zeek \
  || fail "sensor.zeek does not add a capture-loss filter"
grep -Fq '$config=table(["use_json"] = "F")' sensor/docker/zeek/scripts/sensor.zeek \
  || fail "capture-loss filter must force TSV output"

echo "== community-id is opt-in =="
if grep -Eq '^[[:space:]]*@load policy/protocols/conn/community-id-logging' \
  sensor/docker/zeek/scripts/sensor.zeek; then
  fail "sensor.zeek must not load community-id unconditionally"
fi
grep -q '^@load policy/protocols/conn/community-id-logging$' \
  sensor/internal/render/testdata/golden/default/zeek/local.zeek \
  || fail "community-id-enabled golden local.zeek is missing the load"
grep -q '^redef CommunityID::seed = 0;$' \
  sensor/internal/render/testdata/golden/default/zeek/local.zeek \
  || fail "community-id-enabled golden local.zeek is missing seed 0"
if grep -q 'community-id-logging' \
  sensor/internal/render/testdata/golden/community-id-off/zeek/local.zeek; then
  fail "community-id-off golden local.zeek still loads community-id"
fi

echo "== deploy stop window =="
grep -q '^    stop_grace_period: "30s"$' sensor/interface/deploy/docker-compose.yaml \
  || fail "deploy compose must keep stop_grace_period 30s"

echo "zeek static contract passed"
