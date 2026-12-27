#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TAG="${1:-${TAG:-sensor-suricata:ci}}"
WORK="${WORK:-$(mktemp -d)}"
EVIDENCE="${EVIDENCE:-$WORK/evidence}"
mkdir -p "$WORK" "$EVIDENCE"

cleanup() {
  local status=$?
  exit "$status"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

docker image inspect "$TAG" >/dev/null 2>&1 || fail "image $TAG is not loaded"

fixtures="$ROOT/sensor/docker/suricata/ci/community-id"
test -s "$fixtures/combined.pcap.gz" || fail "missing community-id pcap fixture"

rules_dir="$WORK/rules"
mkdir -p "$rules_dir" "$WORK/fixtures"
cp "$fixtures/test.rules" "$rules_dir/suricata.rules"
container="$(docker create "$TAG")"
docker cp "$container:/etc/suricata/classification.config" \
  "$rules_dir/classification.config"
docker rm "$container" >/dev/null
gzip -dc "$fixtures/combined.pcap.gz" >"$WORK/fixtures/combined.pcap"

run_case() {
  local log_dir="$1"
  shift
  mkdir -p "$log_dir"
  docker run --rm --read-only \
    --tmpfs /var/run/suricata:size=1m \
    --tmpfs /var/lib/suricata/cache:size=16m \
    -e SURICATA_RUN_SCRIPT= \
    -e SURICATA_RULES_WATCH=0 \
    -v "$rules_dir:/var/lib/suricata/rules:ro" \
    -v "$WORK/fixtures:/fixtures:ro" \
    -v "$log_dir:/var/log/suricata" \
    "$TAG" -r /fixtures/combined.pcap -k none \
    --set pcap-file.checksum-checks=no \
    --set runmode=single "$@"
}

verify_case() {
  local seed="$1"
  local baseline="$2"
  local log_dir="$3"
  if ! python3 -I "$fixtures/verify_eve.py" \
    --eve "$log_dir/eve.json" \
    --baseline "$fixtures/$baseline" \
    --seed "$seed" \
    >"$WORK/verify-$seed.log" 2>&1; then
    echo "community-id verification failed (seed=$seed, baseline=$baseline)" >&2
    cat "$WORK/verify-$seed.log" >&2
    head -n 40 "$log_dir/eve.json" >&2 || true
    exit 1
  fi
  cat "$WORK/verify-$seed.log"
}

for spec in 0:baseline_deflt.json 1:baseline_seed1.json 7:baseline_seed7.json; do
  seed="${spec%%:*}"
  baseline="${spec#*:}"
  log_dir="$WORK/eve-seed-$seed"
  if ! run_case "$log_dir" \
    --set outputs.0.eve-log.community-id=yes \
    --set "outputs.0.eve-log.community-id-seed=$seed" \
    >"$WORK/run-seed-$seed.log" 2>&1; then
    echo "suricata run failed (seed=$seed)" >&2
    cat "$WORK/run-seed-$seed.log" >&2
    exit 1
  fi
  verify_case "$seed" "$baseline" "$log_dir"
done

default_log="$WORK/eve-seed-default"
if ! run_case "$default_log" \
  --set outputs.0.eve-log.community-id=yes \
  >"$WORK/run-seed-default.log" 2>&1; then
  echo "suricata run failed (default seed)" >&2
  cat "$WORK/run-seed-default.log" >&2
  exit 1
fi
verify_case 0 baseline_deflt.json "$default_log"

high_log="$WORK/eve-seed-65535"
if ! run_case "$high_log" \
  --set outputs.0.eve-log.community-id=yes \
  --set outputs.0.eve-log.community-id-seed=65535 \
  --set 'bpf-filter=not (icmp and icmp[0] == 11)' \
  >"$WORK/run-seed-65535.log" 2>&1; then
  echo "suricata rejected valid seed 65535" >&2
  cat "$WORK/run-seed-65535.log" >&2
  exit 1
fi
if ! python3 -I "$fixtures/verify_eve.py" \
  --eve "$high_log/eve.json" --format-only \
  >"$WORK/verify-65535.log" 2>&1; then
  echo "seed 65535 produced invalid community_id values" >&2
  cat "$WORK/verify-65535.log" >&2
  head -n 40 "$high_log/eve.json" >&2 || true
  exit 1
fi

if run_case "$WORK/eve-seed-65536" \
  --set outputs.0.eve-log.community-id=yes \
  --set outputs.0.eve-log.community-id-seed=65536 \
  >"$WORK/run-seed-65536.log" 2>&1; then
  fail "suricata accepted out-of-range seed 65536"
fi
grep -F 'invalid community-id-seed' "$WORK/run-seed-65536.log"

echo "suricata community-id smoke passed"
